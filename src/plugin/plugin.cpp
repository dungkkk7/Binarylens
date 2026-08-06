#include <fstream>
#include <thread>
#include <string>
#include <iostream>
#include <sstream>
#include <chrono>
#include <algorithm>
#include <cstdlib>
#include <iomanip>
#include <map>
#include <unistd.h>
#include <set>

#include "../helper/httplib.h"
#include "../helper/helper.h"
#include "plugin.h"

#include <idp.hpp>
#include <ida.hpp>
#include <loader.hpp>
#include <kernwin.hpp>
#include <funcs.hpp>
#include <name.hpp>
#include <hexrays.hpp>
#include <gdl.hpp>
#include <typeinf.hpp>
#include <xref.hpp>
#include <bytes.hpp>
#include <segment.hpp>

std::string GetXrefContext(func_t* func_ptr) {
    if (!func_ptr) return "";
    std::string xref_context = "\n=== Cross-Reference & Global Variable Context ===\n";

    // 1. Collect Callers (filtered, non-CRT, truncated intelligently)
    xref_context += "Callers (Functions that call this function):\n";
    int caller_cnt = 0;
    int total_callers = 0;

    for (ea_t ref = get_first_fcref_to(func_ptr->start_ea); ref != BADADDR; ref = get_next_fcref_to(func_ptr->start_ea, ref)) {
        total_callers++;
        if (caller_cnt < 10) {
            func_t* caller_func = get_func(ref);
            if (caller_func && caller_func->start_ea != func_ptr->start_ea) {
                qstring cname;
                get_func_name(&cname, caller_func->start_ea);
                xref_context += "  - " + std::string(cname.c_str()) + "\n";
                caller_cnt++;
            }
        }
    }
    if (total_callers > caller_cnt && caller_cnt > 0) {
        xref_context += "  (... and " + std::to_string(total_callers - caller_cnt) + " more callers)\n";
    }
    if (caller_cnt == 0) {
        xref_context += "  (None / Root entry point)\n";
    }

    // 2. Collect Callees (categorized & noise-filtered)
    xref_context += "\nCallees (User functions & APIs called by this function):\n";
    std::set<std::string> user_callees;
    std::set<std::string> api_callees;

    for (ea_t ea = func_ptr->start_ea; ea < func_ptr->end_ea; ea = get_item_end(ea)) {
        ea_t target = get_first_fcref_from(ea);
        while (target != BADADDR) {
            qstring target_name;
            if (get_name(&target_name, target) > 0) {
                std::string tname = target_name.c_str();
                if (qstrncmp(tname.c_str(), "sub_", 4) == 0 || qstrncmp(tname.c_str(), "nullsub_", 8) == 0) {
                    user_callees.insert(tname);
                } else if (!ContainsSubstring(tname, "std::") && !ContainsSubstring(tname, "__") && tname != "memcpy" && tname != "memset" && tname != "strlen") {
                    api_callees.insert(tname);
                }
            }
            target = get_next_fcref_from(ea, target);
        }
    }

    if (!user_callees.empty()) {
        xref_context += "  Internal Subroutines:\n";
        int cnt = 0;
        for (const auto& name : user_callees) {
            if (cnt++ >= 10) break;
            xref_context += "    - " + name + "\n";
        }
    }
    if (!api_callees.empty()) {
        xref_context += "  Key APIs & Libraries:\n";
        int cnt = 0;
        for (const auto& name : api_callees) {
            if (cnt++ >= 15) break;
            xref_context += "    - " + name + "\n";
        }
    }
    if (user_callees.empty() && api_callees.empty()) {
        xref_context += "  (None / Leaf function)\n";
    }

    // 3. Collect Global Variables & Their Cross-References Across Binary
    xref_context += "\nGlobal Data Symbols & Usage in Other Functions:\n";
    std::set<ea_t> global_eas;

    for (ea_t ea = func_ptr->start_ea; ea < func_ptr->end_ea; ea = get_item_end(ea)) {
        ea_t dref = get_first_dref_from(ea);
        while (dref != BADADDR) {
            if (dref < func_ptr->start_ea || dref >= func_ptr->end_ea) {
                segment_t* seg = getseg(dref);
                if (seg && (seg->type == SEG_DATA || seg->type == SEG_BSS)) {
                    global_eas.insert(dref);
                }
            }
            dref = get_next_dref_from(ea, dref);
        }
    }

    if (global_eas.empty()) {
        xref_context += "  (No global data variables referenced)\n";
    } else {
        int g_cnt = 0;
        for (ea_t gea : global_eas) {
            if (g_cnt++ >= 8) break;
            qstring gname;
            get_name(&gname, gea);
            std::string s_gname = gname.c_str();

            std::set<std::string> other_funcs;
            for (ea_t ref = get_first_dref_to(gea); ref != BADADDR && other_funcs.size() < 5; ref = get_next_dref_to(gea, ref)) {
                func_t* other_func = get_func(ref);
                if (other_func && other_func->start_ea != func_ptr->start_ea) {
                    qstring ofname;
                    get_func_name(&ofname, other_func->start_ea);
                    other_funcs.insert(ofname.c_str());
                }
            }

            std::ostringstream ss;
            ss << std::hex << gea;
            xref_context += "  - " + s_gname + " (0x" + ss.str() + ")";
            if (!other_funcs.empty()) {
                xref_context += " -> Also accessed by: [";
                bool first = true;
                for (const auto& fn : other_funcs) {
                    if (!first) xref_context += ", ";
                    xref_context += fn;
                    first = false;
                }
                xref_context += "]";
            }
            xref_context += "\n";
        }
    }

    return xref_context;
}

std::string GetCalleeDecompiledCode(func_t* func_ptr, int max_callees = 8) {
    if (!func_ptr) return "";
    std::string callee_code_block;
    std::set<ea_t> processed_callees;
    int count = 0;

    for (ea_t ea = func_ptr->start_ea; ea < func_ptr->end_ea; ea = get_item_end(ea)) {
        ea_t target = get_first_fcref_from(ea);
        while (target != BADADDR) {
            func_t* callee = get_func(target);
            if (callee && callee->start_ea != func_ptr->start_ea && processed_callees.find(callee->start_ea) == processed_callees.end()) {
                processed_callees.insert(callee->start_ea);

                qstring callee_name;
                get_func_name(&callee_name, callee->start_ea);
                std::string s_cname = callee_name.c_str();

                // Only decompile user subroutines or non-imported internal functions
                if (qstrncmp(s_cname.c_str(), "sub_", 4) == 0 || (callee->flags & FUNC_LIB) == 0) {
                    hexrays_failure_t hf;
                    cfuncptr_t cfunc = decompile(callee, &hf, 0);
                    if (cfunc) {
                        const strvec_t& pseudocode = cfunc->get_pseudocode();
                        if (!pseudocode.empty()) {
                            std::ostringstream ss;
                            ss << std::hex << callee->start_ea;
                            callee_code_block += "\n// ================================================================================\n";
                            callee_code_block += "// DECOMPILED CODE OF CALLEE SUBROUTINE: " + s_cname + " (0x" + ss.str() + ")\n";
                            callee_code_block += "// ================================================================================\n";
                            for (const simpleline_t& line : pseudocode) {
                                qstring clean_line = line.line;
                                tag_remove(&clean_line);
                                callee_code_block += clean_line.c_str();
                                callee_code_block += "\n";
                            }
                            count++;
                            if (count >= max_callees) break;
                        }
                    }
                }
            }
            target = get_next_fcref_from(ea, target);
        }
        if (count >= max_callees) break;
    }

    if (!callee_code_block.empty()) {
        std::string header = "\n\n================================================================================\n";
        header += "=== FULL DECOMPILED C CODE OF CALLED CHILD SUBROUTINES (CALLEES) ===\n";
        header += "================================================================================\n";
        return header + callee_code_block;
    }

    return "";
}

static bool ParseModelAddress(const std::string& key, ea_t* address) {
    if (!address) return false;

    size_t prefix = key.find("0x");
    if (prefix == std::string::npos)
        prefix = key.find("0X");
    if (prefix == std::string::npos)
        return false;

    const char* begin = key.c_str() + prefix + 2;
    char* end = nullptr;
    unsigned long long value = std::strtoull(begin, &end, 16);
    if (end == begin)
        return false;

    *address = static_cast<ea_t>(value);
    return true;
}

static double ReadModelConfidence(
    const std::string& filepath,
    const std::string& section,
    const std::string& key,
    double default_value
) {
    std::string value = ReadIniValue(filepath, section, key);
    if (value.empty())
        return default_value;

    try {
        double confidence = std::stod(value);
        if (confidence < 0.0 || confidence > 1.0)
            return default_value;
        return confidence;
    }
    catch (const std::exception&) {
        return default_value;
    }
}

static const char* GetBasicBlockKind(const qflow_chart_t& flow, size_t index) {
    if (flow.is_ret_block(index))
        return "return";
    if (flow.is_noret_block(index))
        return "no-return";

    const qbasic_block_t& block = flow.blocks[index];
    if (block.succ.size() > 1)
        return "branch";
    for (int successor : block.succ) {
        if (successor >= 0 && static_cast<size_t>(successor) <= index)
            return "loop/back-edge";
    }
    return "linear";
}

static std::string GetLogicBlockContext(func_t* func_ptr) {
    if (!func_ptr)
        return "";

    qflow_chart_t flow(
        "BinaryLens Logic Blocks",
        func_ptr,
        func_ptr->start_ea,
        func_ptr->end_ea,
        FC_NOEXT
    );

    if (flow.blocks.empty())
        return "";

    std::ostringstream context;
    context << "\n=== LOGIC BLOCK MAP (use these addresses for comments) ===\n";
    context << "Return one concise comment only for important blocks in [LogicBlockComments].\n";

    for (size_t i = 0; i < flow.blocks.size(); i++) {
        const qbasic_block_t& block = flow.blocks[i];
        context << "Block " << i << ": start=0x" << std::hex << block.start_ea
                << ", end=0x" << block.end_ea
                << ", kind=" << GetBasicBlockKind(flow, i)
                << ", successors=[";

        for (size_t successor_index = 0; successor_index < block.succ.size(); successor_index++) {
            if (successor_index > 0)
                context << ", ";
            int successor = block.succ[successor_index];
            if (successor >= 0 && static_cast<size_t>(successor) < flow.blocks.size())
                context << "0x" << flow.blocks[successor].start_ea;
        }
        context << "]\n";
    }

    return context.str();
}

static lvar_t* FindLocalVariable(lvars_t* lvars, const std::string& name) {
    if (!lvars)
        return nullptr;

    for (size_t i = 0; i < lvars->size(); i++) {
        lvar_t* lvar = &(*lvars)[i];
        if (lvar->name == name.c_str())
            return lvar;
    }
    return nullptr;
}

static bool ParseModelVariableType(const std::string& type_text, tinfo_t* type_info) {
    if (!type_info)
        return false;

    std::string normalized_type = type_text;
    TrimStr(normalized_type);
    while (!normalized_type.empty() && normalized_type.back() == ';') {
        normalized_type.pop_back();
        TrimStr(normalized_type);
    }

    if (normalized_type.empty() || normalized_type == "unknown" || normalized_type == "auto")
        return false;

    std::string declaration = normalized_type + " __binarylens_value;";
    qstring parsed_name;
    return parse_decl(
        type_info,
        &parsed_name,
        nullptr,
        declaration.c_str(),
        PT_SIL | PT_VAR | PT_HIGH
    );
}

static int ApplyVariableTypesFromFile(
    const std::string& response_path,
    vdui_t* vdui
) {
    if (!vdui || !vdui->cfunc)
        return 0;

    auto variable_types = ReadIniSection(response_path, "VariableTypes");
    int applied_count = 0;

    for (const auto& entry : variable_types) {
        const std::string& original_name = entry.first;
        const std::string& type_text = entry.second;
        double confidence = ReadModelConfidence(
            response_path,
            "VariableTypeConfidence",
            original_name,
            0.85
        );

        if (confidence < 0.75) {
            LogMessage(LOG_PATH, 0, "Skipping low-confidence type for (%s): %.2f\n", original_name.c_str(), confidence);
            continue;
        }

        tinfo_t type_info;
        if (!ParseModelVariableType(type_text, &type_info)) {
            LogMessage(LOG_PATH, 1, "[BinaryLens] Failed to parse type for (%s): %s\n", original_name.c_str(), type_text.c_str());
            continue;
        }

        lvars_t* lvars = vdui->cfunc->get_lvars();
        lvar_t* lvar = FindLocalVariable(lvars, original_name);
        if (!lvar) {
            LogMessage(LOG_PATH, 0, "Type target not found: (%s)\n", original_name.c_str());
            continue;
        }

        if (lvar->has_user_type()) {
            LogMessage(LOG_PATH, 0, "Preserving existing user-defined type for (%s)\n", original_name.c_str());
            continue;
        }

        if (vdui->set_lvar_type(lvar, type_info)) {
            LogMessage(LOG_PATH, 0, "Applied type (%s) to (%s)\n", type_text.c_str(), original_name.c_str());
            applied_count++;
        }
        else {
            LogMessage(LOG_PATH, 1, "[BinaryLens] IDA rejected type (%s) for (%s)\n", type_text.c_str(), original_name.c_str());
        }
    }

    return applied_count;
}

static bool ApplyFunctionPrototypeFromFile(
    const std::string& response_path,
    func_t* func
) {
    if (!func)
        return false;

    std::string prototype = ReadIniValue(response_path, "FunctionInfo", "prototype");
    if (prototype.empty())
        return false;

    double confidence = ReadModelConfidence(
        response_path,
        "FunctionInfo",
        "prototype_confidence",
        0.85
    );
    if (confidence < 0.75) {
        LogMessage(LOG_PATH, 0, "Skipping low-confidence function prototype: %.2f\n", confidence);
        return false;
    }

    if (apply_cdecl(nullptr, func->start_ea, prototype.c_str(), 0)) {
        LogMessage(LOG_PATH, 0, "Applied function prototype (%.2f): %s\n", confidence, prototype.c_str());
        return true;
    }

    LogMessage(LOG_PATH, 1, "[BinaryLens] Failed to apply function prototype: %s\n", prototype.c_str());
    return false;
}

static int ApplyLogicBlockComments(
    const std::string& response_path,
    func_t* func,
    cfunc_t* cfunc
) {
    if (!func)
        return 0;

    auto block_comments = ReadIniSection(response_path, "LogicBlockComments");
    int applied_count = 0;

    for (const auto& entry : block_comments) {
        ea_t block_start = BADADDR;
        if (!ParseModelAddress(entry.first, &block_start) ||
            block_start < func->start_ea || block_start >= func->end_ea) {
            LogMessage(LOG_PATH, 0, "Ignoring invalid logic block address: %s\n", entry.first.c_str());
            continue;
        }

        std::string comment = entry.second;
        TrimStr(comment);
        if (comment.empty())
            continue;
        if (comment.size() > 400)
            comment.resize(400);

        std::string formatted_comment = "[BinaryLens] " + comment;
        set_cmt(block_start, formatted_comment.c_str(), false);

        if (cfunc) {
            cfunc->set_user_cmt(treeloc_t{block_start, ITP_BLOCK1}, formatted_comment.c_str());
        }
        applied_count++;
    }

    if (cfunc && applied_count > 0)
        cfunc->save_user_cmts();

    return applied_count;
}





bool sub_rename_end = true;
bool var_rename_end = true;

int sub_ren_pass_count = 0;
std::vector<std::string> failed_func_names;

bool IsSubPresentInBin() {
    int func_num = get_func_qty();

    LogMessage(LOG_PATH, 0, "IsSubPresentInBin func num: (%d)\n", func_num);

    std::string all_subs;
    for (int i = 0; i < func_num; i++) {
        func_t* cur_func = getn_func(i);
        if (cur_func == nullptr) {
            LogMessage(LOG_PATH, 0, "WARNING: (IsSubPresentInBin) getn_func(%d) returned nullptr.\n", i);
            return false;
        }

        qstring func_name;
        if (get_func_name(&func_name, cur_func->start_ea) <= 0) {
            LogMessage(LOG_PATH, 0, "WARNING: (IsSubPresentInBin) Failed to get function name at (%a)\n", cur_func->start_ea);
            return false;
        }

        // Skip previously failed funcs
        if (std::find(failed_func_names.begin(), failed_func_names.end(), func_name.c_str()) != failed_func_names.end()) {
            continue;
        }

        // Check if the funcs name starts with sub_
        if (qstrncmp(func_name.c_str(), "sub_", 4) == 0) {
            return true;
        }

        continue;
    }

    return false;
}

std::string RemoveVarDefinitions(const std::string& code) {
    // matches "<str>; //"
    static const std::regex pattern(R"(.*;\s*//)");

    std::string result;
    std::string line;
    std::istringstream stream(code);

    while (std::getline(stream, line)) {
        if (line.find('=') != std::string::npos || !std::regex_search(line, pattern)) {
            result += line + "\n";
        }
    }

    return result;
}

std::string GetFuncs() {
    int sub_num = 0;
    int func_num = get_func_qty();

    LogMessage(LOG_PATH, 0, "GetFuncs func num: (%d)\n", func_num);

    std::string all_subs;
    for (int i = 0; i < func_num; i++) {
        func_t* cur_func = getn_func(i);
        if (cur_func == nullptr) {
            LogMessage(LOG_PATH, 3, "ERROR: getn_func(%d) returned nullptr.\n", i);
            return std::string();
        }

        qstring func_name;
        if (get_func_name(&func_name, cur_func->start_ea) <= 0) {
            LogMessage(LOG_PATH, 3, "Failed to get function name at (%a)\n", cur_func->start_ea);
            return std::string();
        }

        // We don't want to give all functions, just the subs and main functions
        if (qstrncmp(func_name.c_str(), "sub_", 4) != 0 &&
            qstrncmp(func_name.c_str(), "main", 4) != 0 &&
            qstrncmp(func_name.c_str(), "WinMain", 7) != 0 &&
            qstrncmp(func_name.c_str(), "start", 5) != 0 &&
            qstrncmp(func_name.c_str(), "entry", 5) != 0 &&
            qstrncmp(func_name.c_str(), "DllMain", 7) != 0 &&
            qstrncmp(func_name.c_str(), "DriverEntry", 11) != 0) {
            continue;
        }

        cfuncptr_t cfunc = decompile(cur_func);
        if (cfunc == nullptr) {
            LogMessage(LOG_PATH, 1, "[BinaryLens] WARNING: Failed to decompile (%s), skiping it.\n", func_name.c_str());
            failed_func_names.push_back(func_name.c_str());
            continue;
        }

        const strvec_t& pseudocode = cfunc->get_pseudocode();
        if (pseudocode.empty()) {
            LogMessage(LOG_PATH, 1, "[BinaryLens] WARNING: No pseudocode available for function (%s)"
                ", skiping it.\n", func_name.c_str()
            );
            failed_func_names.push_back(func_name.c_str());
            continue;
        }

        sub_num++;

        for (const simpleline_t& line : pseudocode) {
            qstring clean_line = line.line;
            tag_remove(&clean_line);
            all_subs += clean_line.c_str();
            all_subs += "\n";
        }
        all_subs += "\n";
    }

    LogMessage(LOG_PATH, 0, "Total decompiled subs: (%d)\n", sub_num);

    return all_subs;
}

bool RenameSubsFromFile(std::string& renamed_funcs_path, int* renamed_sub_count) {
    int func_num = get_func_qty();
    LogMessage(LOG_PATH, 0, "RenameFuncs func num: (%d)\n", func_num);

    std::string all_funcs;
    for (int i = 0; i < func_num; i++) {
        func_t* cur_func = getn_func(i);
        if (cur_func == nullptr) {
            LogMessage(LOG_PATH, 3, "ERROR: getn_func(%d) returned nullptr.\n", i);
            return false;
        }

        qstring func_name;
        if (get_func_name(&func_name, cur_func->start_ea) <= 0) {
            LogMessage(LOG_PATH, 1, "[BinaryLens] WARNING: Failed to get function name at (%a)"
                ", skiping it.\n", cur_func->start_ea
            );
            continue;
        }

        // Skip if the funcs name doesn't start with sub_
        if (qstrncmp(func_name.c_str(), "sub_", 4) != 0) {
            continue;
        }

        std::string renamed_sub = ReadIniValue(renamed_funcs_path, "RenamedFunctions", func_name.c_str());

        if (renamed_sub.empty()) {
            LogMessage(LOG_PATH, 0, "WARNING: Function not found in response, skiping it: (%s)\n", func_name.c_str());
            continue;
        }

        if (!set_name(cur_func->start_ea, renamed_sub.c_str(), SN_NOWARN | SN_FORCE)) {
            LogMessage(LOG_PATH, 1, "[BinaryLens] WARNING: Failed to rename (%s) to (%s)\n", func_name.c_str(), renamed_sub.c_str());
        }
        else {
            LogMessage(LOG_PATH, 0, "Renamed (%s) to (%s)\n", func_name.c_str(), renamed_sub.c_str());
            (*renamed_sub_count)++;
        }
    }

    return true;
}

bool RenameVariablesFromFile(std::string renamed_vars_path, VarRenameContext rename_context, int* renamed_var_count) {
    func_t* func = get_func(rename_context.func_ea);
    if (!func)
        return false;

    vdui_t* vdui = open_pseudocode(func->start_ea, OPF_REUSE);
    if (!vdui || !vdui->cfunc)
        return false;

    lvars_t* lvars = vdui->cfunc->get_lvars();
    if (!lvars)
        return false;

    LogMessage(LOG_PATH, 0, "RenameVariablesFromFile lvar num: (%d)\n", lvars->size());

    int applied_type_count = ApplyVariableTypesFromFile(renamed_vars_path, vdui);
    if (applied_type_count > 0) {
        LogMessage(LOG_PATH, 1, "[BinaryLens] Applied %d inferred local variable types.\n", applied_type_count);
    }
    lvars = vdui->cfunc->get_lvars();
    if (!lvars)
        return false;

    for (size_t i = 0; i < lvars->size(); i++) {
        lvar_t* lvar = &(*lvars)[i];
        if (lvar->name.empty())
            continue;

        std::string var_name = lvar->name.c_str();
        LogMessage(LOG_PATH, 0, "Processing var: (%s)\n", var_name.c_str());

        std::string renamed_var = ReadIniValue(renamed_vars_path, "RenamedLocals", var_name);

        if (renamed_var.empty()) {
            LogMessage(LOG_PATH, 0, "WARNING: Var not found in response, skipping it: (%s)\n", lvar->name.c_str());
            continue;
        }

        if (var_name == renamed_var) {
            LogMessage(LOG_PATH, 0, "Var name is the same as the new name, skipping it: (%s)\n", var_name.c_str());
            continue;
        }

        if (!(vdui->rename_lvar(lvar, renamed_var.c_str(), true))) {
            LogMessage(LOG_PATH, 1, "[BinaryLens] WARNING: Failed to rename (%s) to (%s)\n", var_name.c_str(), renamed_var.c_str());
        }
        else {
            LogMessage(LOG_PATH, 0, "Renamed (%s) to (%s)\n", var_name.c_str(), renamed_var.c_str());
            (*renamed_var_count)++;
        }

        lvars = vdui->cfunc->get_lvars();
    }

    return true;
}

/*
* The execute() func is invoked via execute_sync() to run in the main thread once the HTTP response is received.
* This approach is necessary because IDA's API functions are not thread safe and must be called from the main thread.
*/
class RenameSubs : public exec_request_t {
public:
    std::string model_response;

    ssize_t execute() override {
        static std::string bin_summary;

        std::string renamed_subs_path = GetTempFilePath("sub");
        if (renamed_subs_path.empty()) {
            LogMessage(LOG_PATH, 3, "ERROR: GetTempFilePath failed\n");
            sub_ren_pass_count = 0;
            bin_summary.clear();
            sub_rename_end = true;
            return 1;
        }

        // Save the server response to a temp file so it can be read without parsing
        if (!SaveFileContent(renamed_subs_path, model_response)) {
            LogMessage(LOG_PATH, 3, "ERROR: SaveFileContent failed!\n");
            sub_ren_pass_count = 0;
            bin_summary.clear();
            sub_rename_end = true;
            return 1;
        }

        static int renamed_sub_count = 0;
        if (!RenameSubsFromFile(renamed_subs_path, &renamed_sub_count)) {
            LogMessage(LOG_PATH, 3, "ERROR: RenameSubsFromFile failed!\n");
            sub_ren_pass_count = 0;
            bin_summary.clear();
            renamed_sub_count = 0;
            sub_rename_end = true;
            return 1;
        }

        std::string summary_val = ReadIniValue(renamed_subs_path, "BinaryInfo", "summary");
        if (summary_val.empty()) {
            LogMessage(LOG_PATH, 3, "Failed to get binary summary! Possible an unexpected server failure.\n");
            sub_ren_pass_count = 0;
            bin_summary.clear();
            renamed_sub_count = 0;
            sub_rename_end = true;
            return 1;
        }

        if (sub_ren_pass_count == 1) {
            bin_summary = summary_val;
        }

        // Retry renaming one more time if there are still subs left. The models sometimes miss a few subs.
        if (sub_ren_pass_count == 1) {
            if (IsSubPresentInBin()) {
                LogMessage(LOG_PATH, 1, "Starting second pass to rename remaining functions...\n");
                RenameAllSubs();
                DeleteTempFile(renamed_subs_path);
                return 0;
            }
        }

        std::string renamed_count = "Successfully renamed " + std::to_string(renamed_sub_count) + " subroutines.\n\n";
        std::string final_summary = renamed_count + "Binary Analysis Summary:\n\n" + bin_summary + "\n";

        LogMessage(LOG_PATH, 2, WrapText(final_summary, 120).c_str());

        DeleteTempFile(renamed_subs_path);

        sub_ren_pass_count = 0;
        bin_summary.clear();
        renamed_sub_count = 0;
        sub_rename_end = true;
        return 0;
    }
};

bool RenameAllSubs() {
    sub_rename_end = false;
    sub_ren_pass_count++;

    if (sub_ren_pass_count == 1) {
        LogMessage(LOG_PATH, 1, "[BinaryLens] Function renaming started. This may take a few minutes, please wait...\n");
    }

    if (!IsSubPresentInBin()) {
        LogMessage(LOG_PATH, 3, "No subroutines were found in the binary.\n");
        sub_rename_end = true;
        sub_ren_pass_count = 0;
        return false;
    }

    std::string subs = GetFuncs();
    if (subs.empty()) {
        LogMessage(LOG_PATH, 3, "ERROR: GetFuncs() failed!\n");
        sub_rename_end = true;
        sub_ren_pass_count = 0;
        return false;
    }

	LogMessage(LOG_PATH, 0, "=== Before removing var definitions ===\n%s\n========", subs.c_str());
	subs = RemoveVarDefinitions(subs);

    static qstring user_message;

    if (sub_ren_pass_count == 1) {
        size_t max_size = 250;
        if (!ask_text(
            &user_message,
            max_size,
            nullptr,
            "(optional) Provide information about the binary or what you're searching for:"
        )) {
            user_message = "";
        }
    }

    std::string message = std::string(user_message.c_str());

    // Send the HTTP request in a thread to avoid freezing IDA
    std::thread([subs, message]() {
        std::string api_key;
        std::string model_to_use;

        if (!ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "model_to_use", model_to_use) || model_to_use.empty()) {
            model_to_use = "ag/gemini-3-flash-agent";
            WriteRegistryData("SOFTWARE\\BinaryLensPlugin", "model_to_use", model_to_use.c_str());
        }

        ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Using model: %s\n", model_to_use.c_str());

        if (ContainsSubstring(model_to_use, "ag/gemini-3-flash-agent") || ContainsSubstring(model_to_use, "localhost") || ContainsSubstring(model_to_use, "20128")) {
            // Local model ag/gemini-3-flash-agent does not require API key
            ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "local_api_key", api_key);
        }
        else if (ContainsSubstring(model_to_use, "gemini")) {
            if (!ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "gemini_api_key", api_key)) {
                ThreadLogMessage(LOG_PATH, 3,
                    "API key not found for the selected model (Gemini). Please set it before proceeding."
                    "\n\nYou can do this by navigating to Edit / BinaryLens / Select Model / Gemini / Set API key.\n"
                );
                sub_rename_end = true;
                sub_ren_pass_count = 0;
                return;
            }
        }
        else if (ContainsSubstring(model_to_use, "deepseek")) {
            if (!ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "deepseek_api_key", api_key)) {
                ThreadLogMessage(LOG_PATH, 3,
                    "API key not found for the selected model (deepseek). Please set it before proceeding."
                    "\n\nYou can do this by navigating to Edit/BinaryLens/Select Model/deepseek/Set API key.\n"
                );
                sub_rename_end = true;
                sub_ren_pass_count = 0;
                return;
            }
        }
        else if (ContainsSubstring(model_to_use, "gpt")) {
            if (!ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "openai_api_key", api_key)) {
                ThreadLogMessage(LOG_PATH, 3,
                    "API key not found for the selected model (OpenAI). Please set it before proceeding."
                    "\n\nYou can do this by navigating to Edit/BinaryLens/Select Model/OpenAI/Set API key.\n"
                );
                sub_rename_end = true;
                sub_ren_pass_count = 0;
                return;
            }
        }

        auto start = std::chrono::high_resolution_clock::now();
        ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Waiting for model response...\n");

        std::string model_request = "User message: \n" + message + "\n\nDecompiled Functions:\n" + subs;

        ThreadLogMessage(LOG_PATH, 0, "\n========== Model Request: ==========\n");
        ThreadLogMessage(LOG_PATH, 0, "System Prompt:\n%s\n\nUser Prompt\n%s\n", SUB_REN_SYS_PROMPT, model_request.c_str());
        ThreadLogMessage(LOG_PATH, 0, "====================\n\n");

        std::string model_response = GetResponseFromModel(model_to_use, api_key, SUB_REN_SYS_PROMPT, model_request);
        if (model_response.empty()) {
            sub_rename_end = true;
            sub_ren_pass_count = 0;
            return;
        }

        // Log the model response for debugging
        ThreadLogMessage(LOG_PATH, 0, "\n========== Model Response: ==========\n");
        ThreadLogMessage(LOG_PATH, 0, "%s\n", model_response.c_str());
        ThreadLogMessage(LOG_PATH, 0, "====================\n\n");

        auto stop = std::chrono::high_resolution_clock::now();
        double duration = std::chrono::duration<double>(stop - start).count();
        ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Model response received (took %.2f sec)\n", duration);

        RenameSubs RenameSubs;
        RenameSubs.model_response = std::move(model_response);

        execute_sync(RenameSubs, MFF_WRITE);
        }).detach();

    return true;
}

/*
* The execute() func is invoked via execute_sync() to run in the main thread once the HTTP response is received.
* This approach is necessary because IDA's API functions are not thread safe and must be called from the main thread.
*/
class RenameVars : public exec_request_t {
public:
    VarRenameContext rename_context;

    ssize_t execute() override {
        std::string renamed_vars_path = GetTempFilePath("var");
        if (renamed_vars_path.empty()) {
            LogMessage(LOG_PATH, 3, "ERROR: GetTempFilePath failed\n");
            var_rename_end = true;
            return false;
        }

        // Save the server response to a temp file so it can be read without parsing
        if (!SaveFileContent(renamed_vars_path, rename_context.model_response)) {
            LogMessage(LOG_PATH, 3, "ERROR: SaveFileContent failed!\n");
            var_rename_end = true;
            return false;
        }

        func_t* func = get_func(rename_context.func_ea);
        if (!func) {
            LogMessage(LOG_PATH, 3, "ERROR: get_func failed\n");
            var_rename_end = true;
            return false;
        }

        // Apply the signature before local renaming. The prompt intentionally asks
        // for unnamed prototype parameters so apply_cdecl() does not overwrite the
        // more descriptive local names returned in [RenamedLocals].
        std::string new_func_name = ReadIniValue(renamed_vars_path, "FunctionInfo", "name");
        if (!new_func_name.empty()) {
            qstring cur_fname;
            get_func_name(&cur_fname, func->start_ea);
            if (set_name(func->start_ea, new_func_name.c_str(), SN_NOWARN | SN_FORCE)) {
                LogMessage(LOG_PATH, 1, "[BinaryLens] Renamed function (%s) -> (%s)\n", cur_fname.c_str(), new_func_name.c_str());
            }
        }
        ApplyFunctionPrototypeFromFile(renamed_vars_path, func);

        int renamed_var_count = 0;
        if (rename_context.rename_vars) {
            RenameVariablesFromFile(renamed_vars_path, rename_context, &renamed_var_count);
        }

        LogMessage(LOG_PATH, 1, "[BinaryLens] Successfully renamed %d local variables.\n", renamed_var_count);

        // Rename global data variables
        auto renamed_globals = ReadIniSection(renamed_vars_path, "RenamedGlobals");
        int renamed_global_count = 0;
        for (const auto& kv : renamed_globals) {
            const std::string& old_global_name = kv.first;
            const std::string& new_global_name = kv.second;

            ea_t global_ea = get_name_ea(BADADDR, old_global_name.c_str());
            if (global_ea != BADADDR) {
                if (set_name(global_ea, new_global_name.c_str(), SN_NOWARN | SN_FORCE)) {
                    LogMessage(LOG_PATH, 0, "Renamed global symbol (%s) to (%s)\n", old_global_name.c_str(), new_global_name.c_str());
                    renamed_global_count++;
                }
            }
        }
        if (renamed_global_count > 0) {
            LogMessage(LOG_PATH, 1, "[BinaryLens] Successfully renamed %d global data variables.\n", renamed_global_count);
        }


        std::string summary_val = ReadIniValue(renamed_vars_path, "FunctionInfo", "summary");
        auto api_explanations = ReadIniSection(renamed_vars_path, "ApiAndAlgorithmExplanations");


        if (summary_val.empty() && api_explanations.empty()) {
            LogMessage(LOG_PATH, 3, "ERROR: Failed to get function analysis summary or API explanations!\n");
            var_rename_end = true;
            return false;
        }

        std::string summary = "================================================================================\n";
        summary += "FUNCTION ANALYSIS SUMMARY:\n" + WrapText(summary_val, 80) + "\n\n";

        if (!api_explanations.empty()) {
            summary += "KEY APIS, LIBRARIES & ALGORITHMS:\n";
            for (const auto& kv : api_explanations) {
                summary += "• " + kv.first + ": " + WrapText(kv.second, 76) + "\n";
            }
            summary += "\n";
        }
        summary += "================================================================================\n";

        set_func_cmt(func, summary.c_str(), false);

        // Set inline comments at matching instruction EAs
        if (!api_explanations.empty()) {
            int inline_cmt_count = 0;
            for (const auto& kv : api_explanations) {
                const std::string& item_name = kv.first;
                const std::string& explanation = kv.second;
                std::string cmt = item_name + ": " + explanation;

                for (ea_t ea = func->start_ea; ea < func->end_ea; ea = get_item_end(ea)) {
                    ea_t target = get_first_fcref_from(ea);
                    if (target == BADADDR) {
                        target = get_first_dref_from(ea);
                    }
                    if (target != BADADDR) {
                        qstring qtarget_name;
                        if (get_name(&qtarget_name, target) > 0) {
                            std::string tname = qtarget_name.c_str();
                            if (ContainsSubstring(tname, item_name) || ContainsSubstring(item_name, tname)) {
                                set_cmt(ea, cmt.c_str(), false);
                                inline_cmt_count++;
                            }
                        }
                    }
                }
            }
            LogMessage(LOG_PATH, 1, "[BinaryLens] Added %d inline comments for APIs/algorithms.\n", inline_cmt_count);
        }

        // Apply block-level logic comments and refresh pseudocode view
        vdui_t* vdui = open_pseudocode(func->start_ea, OPF_REUSE);
        int logic_comment_count = 0;
        if (vdui && vdui->cfunc) {
            logic_comment_count = ApplyLogicBlockComments(
                renamed_vars_path,
                func,
                vdui->cfunc
            );
            vdui->refresh_view(true);
        }
        if (logic_comment_count > 0) {
            LogMessage(LOG_PATH, 1, "[BinaryLens] Added %d logic-block comments.\n", logic_comment_count);
        }

        LogMessage(LOG_PATH, 1, "[BinaryLens] Successfully set function comments & API/algorithm annotations.\n");

        // check if the funcs name starts with sub_
        qstring func_name;
        get_func_name(&func_name, func->start_ea);
        if (qstrncmp(func_name.c_str(), "sub_", 4) == 0) {
            LogMessage(LOG_PATH, 3, "We highly recommend renaming all subroutines before analyzing specific functions"
                ", as this ensures more accurate renaming and analysis results.\n"
            );
        }

        DeleteTempFile(renamed_vars_path);
        var_rename_end = true;
        return 0;
    }
};

bool RenameVariables(TWidget* t_widget) {
    LogMessage(LOG_PATH, 1, "[BinaryLens] Variable renaming started. This may take a few minutes, please wait...\n");

    var_rename_end = false;
    vdui_t* vdui = get_widget_vdui(t_widget);
    lvars_t* temp_lvars = vdui->cfunc->get_lvars();
    bool rename_vars = true;

    // If there are no local variables, skip renaming
    if (!temp_lvars || temp_lvars->size() < 1) {
        rename_vars = false;
    }

    if (rename_vars) {
        // Dummy renaming to ensure all variables are listed correctly (IDA bug workaround)
        lvar_t* lvar = &(*temp_lvars)[0];
        std::string dummy_name = std::string(lvar->name.c_str()) + "_";
        vdui->rename_lvar(&(*temp_lvars)[0], dummy_name.c_str(), true);
        temp_lvars = vdui->cfunc->get_lvars();
    }

    const strvec_t& pseudocode = vdui->cfunc->get_pseudocode();
    if (pseudocode.empty()) {
        LogMessage(LOG_PATH, 3, "ERROR: No pseudocode available for function\n");
        var_rename_end = true;
        return false;
    }

    std::string func;
    for (const simpleline_t& line : pseudocode) {
        qstring clean_line = line.line;
        tag_remove(&clean_line);
        func += clean_line.c_str();
        func += "\n";
    }

    ea_t func_ea = vdui->cfunc->entry_ea;
    func_t* func_ptr = get_func(func_ea);
    func += GetXrefContext(func_ptr);
    func += GetCalleeDecompiledCode(func_ptr);
    func += GetLogicBlockContext(func_ptr);

    // Send the HTTP request in a thread to avoid freezing IDA
    std::thread([func = std::move(func), func_ea, rename_vars]() {


        std::string api_key;
        std::string model_to_use;

        if (!ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "model_to_use", model_to_use) || model_to_use.empty()) {
            model_to_use = "ag/gemini-3-flash-agent";
            WriteRegistryData("SOFTWARE\\BinaryLensPlugin", "model_to_use", model_to_use.c_str());
        }

        ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Using model: %s\n", model_to_use.c_str());

        if (ContainsSubstring(model_to_use, "ag/gemini-3-flash-agent") || ContainsSubstring(model_to_use, "localhost") || ContainsSubstring(model_to_use, "20128")) {
            ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "local_api_key", api_key);
        }
        else if (ContainsSubstring(model_to_use, "gemini")) {
            if (!ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "gemini_api_key", api_key)) {
                ThreadLogMessage(LOG_PATH, 3, "API key not found for the selected model (Gemini). Please set it before proceeding."
                    "\n\nYou can do this by navigating to Edit/BinaryLens/Select Model/Gemini/Set API key.\n"
                );
                var_rename_end = true;
                return;
            }
        }
        else if (ContainsSubstring(model_to_use, "deepseek")) {
            if (!ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "deepseek_api_key", api_key)) {
                ThreadLogMessage(LOG_PATH, 3, "API key not found for the selected model (deepseek). Please set it before proceeding."
                    "\n\nYou can do this by navigating to Edit/BinaryLens/Select Model/deepseek/Set API key.\n"
                );
                var_rename_end = true;
                return;
            }
        }
        else if (ContainsSubstring(model_to_use, "gpt")) {
            if (!ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "openai_api_key", api_key)) {
                ThreadLogMessage(LOG_PATH, 3, "API key not found for the selected model (OpenAI). Please set it before proceeding."
                    "\n\nYou can do this by navigating to Edit/BinaryLens/Select Model/OpenAI/Set API key.\n"
                );
                var_rename_end = true;
                return;
            }
        }

        auto start = std::chrono::high_resolution_clock::now();
        ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Waiting for model response...\n");

        ThreadLogMessage(LOG_PATH, 0, "\n========== Model Request: ==========\n");
        ThreadLogMessage(LOG_PATH, 0, "System Prompt:\n%s\n\nUser Prompt\n%s\n", VAR_REN_SYS_PROMPT, func.c_str());
        ThreadLogMessage(LOG_PATH, 0, "====================\n\n");

        std::string model_response = GetResponseFromModel(model_to_use, api_key, VAR_REN_SYS_PROMPT, func);
        if (model_response.empty()) {
            var_rename_end = true;
            return;
        }

        // Log the model response for debugging
        ThreadLogMessage(LOG_PATH, 0, "\n========== Model Response: ==========\n");
        ThreadLogMessage(LOG_PATH, 0, "%s\n", model_response.c_str());
        ThreadLogMessage(LOG_PATH, 0, "====================\n\n");

        auto stop = std::chrono::high_resolution_clock::now();
        double duration = std::chrono::duration<double>(stop - start).count();
        ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Model response received (took %.2f sec)\n", duration);

        VarRenameContext rename_context;
        rename_context.func_ea = func_ea;
        rename_context.model_response = std::move(model_response);
        rename_context.rename_vars = rename_vars;

        RenameVars RenameVars;
        RenameVars.rename_context = std::move(rename_context);

        execute_sync(RenameVars, MFF_WRITE);
        }).detach();

    return true;
}

class DisplayQuestionAnswer : public exec_request_t {
public:
    std::string question;
    std::string answer;

    ssize_t execute() override {
        std::string header = "=== BinaryLens AI Response ===\n\nQuestion:\n" + question + "\n\nAnswer:\n\n" + answer;
        
        LogMessage(LOG_PATH, 1, "\n==================== Q&A ====================\nQuestion: %s\n\nAnswer:\n%s\n=============================================\n", question.c_str(), answer.c_str());

        info("%s", WrapText(header, 100).c_str());

        return 0;
    }
};

bool AskFunctionQuestion(TWidget* t_widget) {
    if (!t_widget) {
        t_widget = get_current_widget();
    }
    vdui_t* vdui = (t_widget != nullptr) ? get_widget_vdui(t_widget) : nullptr;
    if (!vdui || !vdui->cfunc) {
        LogMessage(LOG_PATH, 3, "Please open a Pseudocode (Hex-Rays) window to ask questions about a function.\n");
        return false;
    }

    static qstring user_question;
    size_t max_size = 1000;
    if (!ask_text(
        &user_question,
        max_size,
        nullptr,
        "Enter your question about this decompiled function (e.g., 'Hàm này giải mã data thế nào?', 'API này dùng làm gì?'):"
    )) {
        return false;
    }

    std::string question_str = user_question.c_str();
    TrimStr(question_str);
    if (question_str.empty()) {
        return false;
    }

    const strvec_t& pseudocode = vdui->cfunc->get_pseudocode();
    if (pseudocode.empty()) {
        LogMessage(LOG_PATH, 3, "ERROR: No pseudocode available for function\n");
        return false;
    }

    std::string func_code;
    for (const simpleline_t& line : pseudocode) {
        qstring clean_line = line.line;
        tag_remove(&clean_line);
        func_code += clean_line.c_str();
        func_code += "\n";
    }

    ea_t func_ea = vdui->cfunc->entry_ea;
    func_t* func_ptr = get_func(func_ea);
    func_code += GetXrefContext(func_ptr);
    func_code += GetCalleeDecompiledCode(func_ptr);

    qstring func_name_q;
    get_func_name(&func_name_q, func_ea);
    std::string func_name = func_name_q.c_str();



    LogMessage(LOG_PATH, 1, "[BinaryLens] Asking question about function (%s): '%s'...\n", func_name.c_str(), question_str.c_str());

    std::thread([func_code = std::move(func_code), question_str, func_name]() {
        std::string api_key;
        std::string model_to_use;

        if (!ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "model_to_use", model_to_use) || model_to_use.empty()) {
            model_to_use = "ag/gemini-3-flash-agent";
            WriteRegistryData("SOFTWARE\\BinaryLensPlugin", "model_to_use", model_to_use.c_str());
        }

        ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Using model: %s\n", model_to_use.c_str());

        if (ContainsSubstring(model_to_use, "ag/gemini-3-flash-agent") || ContainsSubstring(model_to_use, "localhost") || ContainsSubstring(model_to_use, "20128")) {
            ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "local_api_key", api_key);
        }
        else if (ContainsSubstring(model_to_use, "gemini")) {
            if (!ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "gemini_api_key", api_key)) {
                ThreadLogMessage(LOG_PATH, 3, "API key not found for Gemini.\n");
                return;
            }
        }
        else if (ContainsSubstring(model_to_use, "deepseek")) {
            if (!ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "deepseek_api_key", api_key)) {
                ThreadLogMessage(LOG_PATH, 3, "API key not found for Deepseek.\n");
                return;
            }
        }
        else if (ContainsSubstring(model_to_use, "gpt")) {
            if (!ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "openai_api_key", api_key)) {
                ThreadLogMessage(LOG_PATH, 3, "API key not found for OpenAI.\n");
                return;
            }
        }

        std::string model_prompt = "User Question about function " + func_name + ":\n" + question_str + "\n\nDecompiled Code:\n" + func_code;

        ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Waiting for model response...\n");

        std::string model_response = GetResponseFromModel(model_to_use, api_key, ASK_FUNC_SYS_PROMPT, model_prompt);
        if (model_response.empty()) {
            return;
        }

        DisplayQuestionAnswer req;
        req.question = question_str;
        req.answer = std::move(model_response);

        execute_sync(req, MFF_WRITE);
    }).detach();

    return true;
}
