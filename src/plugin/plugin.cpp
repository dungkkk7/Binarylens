#include <fstream>
#include <thread>
#include <string>
#include <iostream>
#include <sstream>
#include <chrono>
#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cctype>
#include <iomanip>
#include <map>
#include <queue>
#include <unistd.h>
#include <set>

#include "../helper/httplib.h"
#include "../helper/helper.h"
#include "plugin.h"
#include "struct_recovery.h"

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

static std::string GetStructAccessContext(const strvec_t& pseudocode) {
    std::string code;
    for (const simpleline_t& line : pseudocode) {
        qstring clean_line = line.line;
        tag_remove(&clean_line);
        code += clean_line.c_str();
        code += "\n";
    }
    return binarylens::FormatStructAccessEvidence(
        binarylens::ExtractStructAccessEvidence(code)
    );
}

static std::string GetLocalStorageContext(cfunc_t* cfunc) {
    std::ostringstream context;
    context << "\n=== LOCAL STORAGE EVIDENCE (possible split fields) ===\n";
    if (!cfunc || !cfunc->get_lvars()) {
        context << "No local storage evidence.\n";
        return context.str();
    }

    bool emitted = false;
    for (const lvar_t& lvar : *cfunc->get_lvars()) {
        if (!lvar.is_stk_var() && !lvar.is_split_var())
            continue;
        emitted = true;
        context << "name=" << lvar.name.c_str()
                << ", width=" << lvar.width
                << ", split=" << (lvar.is_split_var() ? "yes" : "no");
        if (lvar.is_stk_var())
            context << ", stack_offset=0x" << std::hex << lvar.get_stkoff() << std::dec;
        context << ", address_taken=" << (lvar.is_used_byref() ? "yes" : "no") << "\n";
    }
    if (!emitted)
        context << "No stack/split local evidence.\n";
    context << "Do not merge unrelated stack locals without shared access/data-flow evidence.\n";
    return context.str();
}

static std::string CleanModelText(std::string text) {
    std::string cleaned;
    std::istringstream lines(text);
    std::string line;

    while (std::getline(lines, line)) {
        TrimStr(line);
        if (line.empty())
            continue;
        if (line == "```" || line == "```ini" || line == "```text")
            continue;

        while (!line.empty() && (line[0] == '-' || line[0] == '*' || line.rfind("\xE2\x80\xA2", 0) == 0)) {
            if (line.rfind("\xE2\x80\xA2", 0) == 0)
                line.erase(0, 3);
            else
                line.erase(line.begin());
            TrimStr(line);
        }

        if (line.rfind("Summary:", 0) == 0)
            line.erase(0, 8);
        else if (line.rfind("Explanation:", 0) == 0)
            line.erase(0, 12);

        for (char& ch : line) {
            if (ch == '`')
                ch = '\'';
        }

        TrimStr(line);
        if (!line.empty()) {
            if (!cleaned.empty())
                cleaned += " ";
            cleaned += line;
        }
    }

    return cleaned;
}

static int CountTextOccurrences(const std::string& text, const std::string& needle) {
    int count = 0;
    size_t offset = 0;
    while ((offset = text.find(needle, offset)) != std::string::npos) {
        count++;
        offset += needle.size();
    }
    return count;
}

static bool IsLowSignalAnalysisText(const std::string& raw_text) {
    std::string text = CleanModelText(raw_text);
    if (text.size() < 32)
        return true;

    std::string lower = text;
    for (char& ch : lower)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));

    static const char* generic_phrases[] = {
        "this function processes data",
        "this function performs a task",
        "this loop iterates through",
        "this condition checks",
        "this function handles",
        "processes the input",
        "performs some operation",
        "manages the data",
        "important for the program"
    };

    int generic_hits = 0;
    for (const char* phrase : generic_phrases)
        generic_hits += CountTextOccurrences(lower, phrase);

    bool has_concrete_evidence = lower.find("0x") != std::string::npos
        || lower.find("sub_") != std::string::npos
        || lower.find("->") != std::string::npos
        || lower.find("return") != std::string::npos
        || lower.find("caller") != std::string::npos
        || lower.find("callee") != std::string::npos
        || lower.find("api") != std::string::npos;

    return generic_hits >= 2 || (generic_hits > 0 && !has_concrete_evidence);
}

static std::string ExtractIniTextValue(
    const std::string& response,
    const std::string& section,
    const std::string& key
) {
    std::istringstream input(response);
    std::string line;
    std::string current_section;
    const std::string target_section = "[" + section + "]";

    while (std::getline(input, line)) {
        TrimStr(line);
        if (line.empty() || line[0] == ';' || line[0] == '#')
            continue;
        if (line.front() == '[' && line.back() == ']') {
            current_section = line;
            continue;
        }
        if (current_section != target_section)
            continue;

        size_t separator = line.find('=');
        if (separator == std::string::npos)
            continue;
        std::string current_key = line.substr(0, separator);
        TrimStr(current_key);
        if (current_key != key)
            continue;

        std::string value = line.substr(separator + 1);
        TrimStr(value);
        return value;
    }

    return "";
}

static bool IsWeakRecoveryResponse(const std::string& response) {
    const std::string summary = ExtractIniTextValue(response, "FunctionInfo", "summary");
    const bool has_analysis_section = response.find("[ApiAndAlgorithmExplanations]") != std::string::npos
        || response.find("[LogicBlockComments]") != std::string::npos
        || response.find("[VariableTypes]") != std::string::npos
        || response.find("[StructCandidates]") != std::string::npos;

    return response.find("[FunctionInfo]") == std::string::npos
        || summary.empty()
        || IsLowSignalAnalysisText(summary)
        || !has_analysis_section;
}

static std::string BuildQualityRepairPrompt(const std::string& original_prompt) {
    std::string repaired = original_prompt;
    repaired += R"PROMPT(

QUALITY REPAIR:
The previous response was rejected because it was generic, incomplete, or not grounded in the supplied function.
Rewrite the complete INI response. For every summary, API explanation, and block comment, cite the concrete variable,
comparison, constant, address, call target, buffer, return value, or caller/callee effect that supports it. Replace any
claim that could apply to an arbitrary function with "insufficient evidence" and confidence below 0.50. Do not add
Markdown, bullets, explanations outside the INI, or multiline values. For struct candidates, include exact base,
offset, size, type, and access evidence; omit candidates whose fields overlap or whose binding is uncertain.
)PROMPT";
    return repaired;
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

static std::string MakeStructTypeName(ea_t function_ea, size_t index) {
    std::ostringstream name;
    name << "BinaryLens_Struct_" << std::hex << function_ea << "_" << index;
    return name.str();
}

static bool BuildStructType(
    const binarylens::StructCandidate& candidate,
    const std::string& type_name,
    tinfo_t* out_type
) {
    if (!out_type)
        return false;

    // Reuse a type generated by an earlier recovery pass. User-created types
    // are never replaced by this path.
    tinfo_t existing;
    if (existing.get_named_type(nullptr, type_name.c_str(), BTF_STRUCT)) {
        *out_type = existing;
        return true;
    }

    tinfo_t structure;
    if (!structure.create_udt(false))
        return false;

    for (const binarylens::StructMemberCandidate& member : candidate.members) {
        tinfo_t member_type;
        if (!ParseModelVariableType(member.type, &member_type))
            return false;
        const size_t parsed_size = member_type.get_size();
        if (parsed_size == BADSIZE || parsed_size != member.size)
            return false;
        if (structure.add_udm(
                member.name.c_str(),
                member_type,
                member.offset * 8,
                0
            ) != TERR_OK) {
            return false;
        }
    }

    if (structure.set_fixed_struct(true) != TERR_OK
        || structure.set_struct_size(candidate.size) != TERR_OK
        || structure.set_named_type(nullptr, type_name.c_str(), 0) != TERR_OK) {
        return false;
    }

    *out_type = structure;
    return true;
}

static int ApplyStructCandidatesFromFile(
    const std::string& response_path,
    vdui_t* vdui,
    func_t* func
) {
    if (!vdui || !vdui->cfunc || !func)
        return 0;

    const std::string response = GetFileContent(response_path);
    std::vector<binarylens::StructCandidate> candidates;
    std::vector<binarylens::StructBindingCandidate> bindings;
    std::string parse_reason;
    if (!binarylens::ParseStructResponseText(response, &candidates, &bindings, &parse_reason)) {
        LogMessage(LOG_PATH, 1, "[BinaryLens] Struct response parse failed: %s\n", parse_reason.c_str());
        return 0;
    }

    int applied_count = 0;
    size_t candidate_index = 0;
    for (const binarylens::StructCandidate& candidate : candidates) {
        const auto binding_it = std::find_if(bindings.begin(), bindings.end(), [&](const auto& binding) {
            return binding.object_id == candidate.id;
        });
        if (binding_it == bindings.end() || binding_it->base.empty()) {
            LogMessage(LOG_PATH, 0, "[BinaryLens] Struct candidate (%s) has no local binding; keeping it as evidence only.\n", candidate.id.c_str());
            continue;
        }

        if (candidate.confidence < 0.85 || binding_it->confidence < 0.85) {
            LogMessage(LOG_PATH, 0, "[BinaryLens] Skipping low-confidence struct (%s): layout %.2f, binding %.2f\n",
                candidate.id.c_str(), candidate.confidence, binding_it->confidence);
            continue;
        }
        bool members_are_confident = true;
        for (const auto& member : candidate.members) {
            if (member.confidence < 0.75) {
                members_are_confident = false;
                break;
            }
        }
        if (!members_are_confident) {
            LogMessage(LOG_PATH, 0, "[BinaryLens] Skipping struct (%s) because a member has low confidence.\n", candidate.id.c_str());
            continue;
        }

        std::string validation_reason;
        if (!binarylens::ValidateStructCandidate(candidate, &validation_reason)) {
            LogMessage(LOG_PATH, 1, "[BinaryLens] Rejecting struct (%s): %s\n", candidate.id.c_str(), validation_reason.c_str());
            continue;
        }

        lvar_t* base_lvar = FindLocalVariable(vdui->cfunc->get_lvars(), binding_it->base);
        if (!base_lvar) {
            LogMessage(LOG_PATH, 0, "[BinaryLens] Struct binding target not found: (%s)\n", binding_it->base.c_str());
            continue;
        }
        if (base_lvar->has_user_type()) {
            LogMessage(LOG_PATH, 0, "[BinaryLens] Preserving existing user-defined type for struct binding (%s).\n", binding_it->base.c_str());
            continue;
        }

        const std::string type_name = MakeStructTypeName(func->start_ea, candidate_index++);
        tinfo_t structure;
        if (!BuildStructType(candidate, type_name, &structure)) {
            LogMessage(LOG_PATH, 1, "[BinaryLens] Failed to build struct type (%s).\n", type_name.c_str());
            continue;
        }

        tinfo_t binding_type = structure;
        if (binding_it->binding_type != "value") {
            if (!binding_type.create_ptr(structure)) {
                LogMessage(LOG_PATH, 1, "[BinaryLens] Failed to create pointer to struct (%s).\n", type_name.c_str());
                continue;
            }
        }

        if (vdui->set_lvar_type(base_lvar, binding_type)) {
            LogMessage(LOG_PATH, 1, "[BinaryLens] Applied struct %s to (%s).\n", type_name.c_str(), binding_it->base.c_str());
            applied_count++;
        }
        else {
            LogMessage(LOG_PATH, 1, "[BinaryLens] IDA rejected struct binding (%s).\n", binding_it->base.c_str());
        }
    }
    return applied_count;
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
    std::set<ea_t> applied_blocks;

    for (const auto& entry : block_comments) {
        ea_t block_start = BADADDR;
        if (!ParseModelAddress(entry.first, &block_start) ||
            block_start < func->start_ea || block_start >= func->end_ea) {
            LogMessage(LOG_PATH, 0, "Ignoring invalid logic block address: %s\n", entry.first.c_str());
            continue;
        }

        std::string comment = CleanModelText(entry.second);
        if (comment.empty() || IsLowSignalAnalysisText(comment) || !applied_blocks.insert(block_start).second)
            continue;
        if (comment.size() > 180)
            comment.resize(180);

        std::string formatted_comment = "[BL] " + comment;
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
std::atomic<bool> recovery_graph_running(false);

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
    int applied_struct_count = ApplyStructCandidatesFromFile(renamed_vars_path, vdui, func);
    if (applied_struct_count > 0) {
        LogMessage(LOG_PATH, 1, "[BinaryLens] Applied %d recovered struct bindings.\n", applied_struct_count);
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
        std::string new_func_name = CleanModelText(ReadIniValue(renamed_vars_path, "FunctionInfo", "name"));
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


        std::string summary_val = CleanModelText(ReadIniValue(renamed_vars_path, "FunctionInfo", "summary"));
        std::string evidence_val = CleanModelText(ReadIniValue(renamed_vars_path, "FunctionInfo", "evidence"));
        std::string side_effects_val = CleanModelText(ReadIniValue(renamed_vars_path, "FunctionInfo", "side_effects"));
        std::string failure_conditions_val = CleanModelText(ReadIniValue(renamed_vars_path, "FunctionInfo", "failure_conditions"));
        std::string analyst_action_val = CleanModelText(ReadIniValue(renamed_vars_path, "FunctionInfo", "analyst_action"));

        std::map<std::string, std::string> api_explanations;
        for (const auto& entry : ReadIniSection(renamed_vars_path, "ApiAndAlgorithmExplanations")) {
            std::string explanation = CleanModelText(entry.second);
            if (!explanation.empty() && !IsLowSignalAnalysisText(explanation))
                api_explanations[CleanModelText(entry.first)] = explanation;
        }


        if (summary_val.empty() && api_explanations.empty()) {
            LogMessage(LOG_PATH, 3, "ERROR: Failed to get function analysis summary or API explanations!\n");
            var_rename_end = true;
            return false;
        }

        std::string summary = "================================================================================\n";
        summary += "FUNCTION ANALYSIS SUMMARY:\n";
        if (!summary_val.empty() && !IsLowSignalAnalysisText(summary_val))
            summary += WrapText(summary_val, 80) + "\n";
        if (!evidence_val.empty())
            summary += "EVIDENCE:\n" + WrapText(evidence_val, 80) + "\n";
        if (!side_effects_val.empty())
            summary += "SIDE EFFECTS:\n" + WrapText(side_effects_val, 80) + "\n";
        if (!failure_conditions_val.empty())
            summary += "FAILURE CONDITIONS:\n" + WrapText(failure_conditions_val, 80) + "\n";
        if (!analyst_action_val.empty())
            summary += "NEXT ANALYST ACTION:\n" + WrapText(analyst_action_val, 80) + "\n";
        summary += "\n";

        if (!api_explanations.empty()) {
            summary += "KEY APIS, LIBRARIES & ALGORITHMS:\n";
            for (const auto& kv : api_explanations) {
                summary += "- " + kv.first + ": " + WrapText(kv.second, 76) + "\n";
            }
            summary += "\n";
        }
        summary += "================================================================================\n";

        set_func_cmt(func, summary.c_str(), false);

        // Set inline comments at matching instruction EAs
        if (!api_explanations.empty()) {
            int inline_cmt_count = 0;
            std::set<ea_t> commented_eas;
            for (const auto& kv : api_explanations) {
                const std::string& item_name = kv.first;
                const std::string& explanation = kv.second;
                std::string cmt = "[BL] " + item_name + ": " + explanation;
                if (cmt.size() > 400)
                    cmt.resize(400);

                for (ea_t ea = func->start_ea; ea < func->end_ea; ea = get_item_end(ea)) {
                    ea_t target = get_first_fcref_from(ea);
                    if (target == BADADDR) {
                        target = get_first_dref_from(ea);
                    }
                    if (target != BADADDR) {
                        qstring qtarget_name;
                        if (get_name(&qtarget_name, target) > 0) {
                            std::string tname = qtarget_name.c_str();
                            if ((ContainsSubstring(tname, item_name) || ContainsSubstring(item_name, tname))
                                && commented_eas.insert(ea).second) {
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

        DeleteTempFile(renamed_vars_path);
        var_rename_end = true;
        return 0;
    }
};

struct RecoveryNode {
    ea_t function_ea = BADADDR;
    std::vector<ea_t> callees;
    std::vector<ea_t> callers;
    size_t unresolved_callees = 0;
};

static bool IsRecoverableFunction(func_t* func) {
    return func != nullptr && (func->flags & FUNC_LIB) == 0;
}

static std::vector<ea_t> GetInternalCallees(func_t* func) {
    std::set<ea_t> unique_callees;
    if (!func)
        return {};

    for (ea_t ea = func->start_ea; ea < func->end_ea; ea = get_item_end(ea)) {
        for (ea_t target = get_first_fcref_from(ea); target != BADADDR; target = get_next_fcref_from(ea, target)) {
            func_t* callee = get_func(target);
            if (callee && callee->start_ea != func->start_ea && IsRecoverableFunction(callee))
                unique_callees.insert(callee->start_ea);
        }
    }

    return std::vector<ea_t>(unique_callees.begin(), unique_callees.end());
}

static bool BuildRecoveryGraph(
    RecoveryScope scope,
    ea_t root_ea,
    std::map<ea_t, RecoveryNode>* graph
) {
    if (!graph)
        return false;
    graph->clear();

    std::set<ea_t> selected;
    if (scope == RecoveryScope::EntireBinary) {
        for (int i = 0; i < get_func_qty(); i++) {
            func_t* func = getn_func(i);
            if (IsRecoverableFunction(func))
                selected.insert(func->start_ea);
        }
    }
    else {
        func_t* root = get_func(root_ea);
        if (!IsRecoverableFunction(root))
            return false;

        std::queue<ea_t> pending;
        pending.push(root->start_ea);
        while (!pending.empty()) {
            ea_t current = pending.front();
            pending.pop();
            if (!selected.insert(current).second)
                continue;

            func_t* func = get_func(current);
            for (ea_t callee_ea : GetInternalCallees(func))
                pending.push(callee_ea);
        }
    }

    for (ea_t function_ea : selected) {
        RecoveryNode node;
        node.function_ea = function_ea;
        node.callees = GetInternalCallees(get_func(function_ea));
        for (ea_t callee_ea : node.callees) {
            if (selected.find(callee_ea) != selected.end())
                node.unresolved_callees++;
        }
        graph->emplace(function_ea, std::move(node));
    }

    for (auto& entry : *graph) {
        RecoveryNode& node = entry.second;
        std::vector<ea_t> filtered_callees;
        for (ea_t callee_ea : node.callees) {
            if (graph->find(callee_ea) != graph->end()) {
                filtered_callees.push_back(callee_ea);
                (*graph)[callee_ea].callers.push_back(node.function_ea);
            }
        }
        node.callees = std::move(filtered_callees);
        node.unresolved_callees = node.callees.size();
    }

    return !graph->empty();
}

class BuildRecoveryPrompt : public exec_request_t {
public:
    ea_t function_ea = BADADDR;
    std::map<ea_t, std::string> recovered_callees;
    std::string prompt;

    ssize_t execute() override {
        func_t* func = get_func(function_ea);
        if (!func)
            return -1;

        cfuncptr_t cfunc = decompile(func);
        if (!cfunc)
            return -1;

        const strvec_t& pseudocode = cfunc->get_pseudocode();
        if (pseudocode.empty())
            return -1;

        prompt.clear();
        prompt += "CURRENT FUNCTION (analyze this function only):\n";
        for (const simpleline_t& line : pseudocode) {
            qstring clean_line = line.line;
            tag_remove(&clean_line);
            prompt += clean_line.c_str();
            prompt += "\n";
        }

        prompt += GetStructAccessContext(pseudocode);
        prompt += GetLocalStorageContext(cfunc);
        prompt += GetXrefContext(func);
        prompt += GetLogicBlockContext(func);
        prompt += "\n=== RECOVERED CALLEE CONTRACTS (processed bottom-up) ===\n";
        if (recovered_callees.empty()) {
            prompt += "(No internal callee has been recovered yet; infer only from this function.)\n";
        }
        else {
            for (const auto& entry : recovered_callees) {
                prompt += "Callee 0x";
                std::ostringstream address;
                address << std::hex << entry.first;
                prompt += address.str() + ": " + entry.second + "\n";
            }
        }
        return 0;
    }
};

static bool LoadModelCredentials(std::string* model_to_use, std::string* api_key) {
    if (!model_to_use || !api_key)
        return false;

    if (!ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "model_to_use", *model_to_use)
        || model_to_use->empty()) {
        *model_to_use = "ag/gemini-3-flash-agent";
        WriteRegistryData("SOFTWARE\\BinaryLensPlugin", "model_to_use", model_to_use->c_str());
    }

    if (ContainsSubstring(*model_to_use, "ag/gemini-3-flash-agent")
        || ContainsSubstring(*model_to_use, "localhost")
        || ContainsSubstring(*model_to_use, "20128")) {
        ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "local_api_key", *api_key);
        return true;
    }

    const char* key_name = nullptr;
    const char* provider_name = nullptr;
    if (ContainsSubstring(*model_to_use, "gemini")) {
        key_name = "gemini_api_key";
        provider_name = "Gemini";
    }
    else if (ContainsSubstring(*model_to_use, "deepseek")) {
        key_name = "deepseek_api_key";
        provider_name = "Deepseek";
    }
    else if (ContainsSubstring(*model_to_use, "gpt")) {
        key_name = "openai_api_key";
        provider_name = "OpenAI";
    }

    if (!key_name || ReadRegistryData("SOFTWARE\\BinaryLensPlugin", key_name, *api_key))
        return true;

    ThreadLogMessage(LOG_PATH, 3, "[BinaryLens] API key not found for %s. Configure it under Edit/BinaryLens/Select model.\n", provider_name);
    return false;
}

static std::string BuildRecoveredCalleeContext(
    ea_t function_ea,
    const std::string& response
) {
    std::ostringstream address;
    address << "0x" << std::hex << function_ea;
    std::string recovered_name = CleanModelText(ExtractIniTextValue(response, "FunctionInfo", "name"));
    std::string context = "name=" + (recovered_name.empty() ? address.str() : recovered_name);
    std::string prototype = CleanModelText(ExtractIniTextValue(response, "FunctionInfo", "prototype"));
    std::string summary = CleanModelText(ExtractIniTextValue(response, "FunctionInfo", "summary"));
    std::string evidence = CleanModelText(ExtractIniTextValue(response, "FunctionInfo", "evidence"));
    if (!prototype.empty())
        context += "; prototype=" + prototype;
    if (!summary.empty())
        context += "; summary=" + summary;
    if (!evidence.empty())
        context += "; evidence=" + evidence;

    std::vector<binarylens::StructCandidate> struct_candidates;
    std::vector<binarylens::StructBindingCandidate> struct_bindings;
    if (binarylens::ParseStructResponseText(response, &struct_candidates, &struct_bindings, nullptr)) {
        for (const auto& candidate : struct_candidates) {
            std::string validation_reason;
            if (!binarylens::ValidateStructCandidate(candidate, &validation_reason))
                continue;
            context += "; struct=" + candidate.id + " base=" + candidate.base + " size=" + std::to_string(candidate.size);
            for (const auto& member : candidate.members) {
                context += " field[0x";
                std::ostringstream offset;
                offset << std::hex << member.offset;
                context += offset.str() + "]=" + member.type;
            }
        }
    }
    return context;
}

static void StartRecoveryGraph(
    std::map<ea_t, RecoveryNode> graph,
    RecoveryScope scope
) {
    if (graph.empty() || recovery_graph_running.exchange(true))
        return;

    var_rename_end = false;
    std::thread([graph = std::move(graph), scope]() mutable {
        std::string model_to_use;
        std::string api_key;
        if (!LoadModelCredentials(&model_to_use, &api_key)) {
            var_rename_end = true;
            recovery_graph_running = false;
            return;
        }

        const char* scope_name = scope == RecoveryScope::EntireBinary
            ? "entire binary"
            : "current call tree";
        ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Bottom-up recovery started for %zu functions (%s).\n", graph.size(), scope_name);

        std::queue<ea_t> ready;
        for (const auto& entry : graph) {
            if (entry.second.unresolved_callees == 0)
                ready.push(entry.first);
        }

        std::set<ea_t> processed;
        std::map<ea_t, std::string> recovered_context;
        while (processed.size() < graph.size()) {
            if (ready.empty()) {
                // A cycle/SCC has no leaf. Break it deterministically, then continue
                // upward; callers still receive the best available callee contract.
                for (const auto& entry : graph) {
                    if (processed.find(entry.first) == processed.end()) {
                        ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Call-graph cycle detected at 0x%a; using a cycle breaker.\n", entry.first);
                        ready.push(entry.first);
                        break;
                    }
                }
            }

            ea_t function_ea = ready.front();
            ready.pop();
            if (!processed.insert(function_ea).second)
                continue;

            BuildRecoveryPrompt prompt_request;
            prompt_request.function_ea = function_ea;
            for (ea_t callee_ea : graph[function_ea].callees) {
                auto recovered = recovered_context.find(callee_ea);
                if (recovered != recovered_context.end())
                    prompt_request.recovered_callees[callee_ea] = recovered->second;
            }

            if (execute_sync(prompt_request, MFF_WRITE) < 0 || prompt_request.prompt.empty()) {
                ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Could not decompile 0x%a; continuing with callers.\n", function_ea);
            }
            else {
                ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Recovering 0x%a (%zu/%zu) from leaf to root.\n", function_ea, processed.size(), graph.size());
                std::string response = GetResponseFromModel(model_to_use, api_key, VAR_REN_SYS_PROMPT, prompt_request.prompt);
                if (!response.empty() && IsWeakRecoveryResponse(response)) {
                    ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Low-signal response at 0x%a; requesting evidence-grounded repair.\n", function_ea);
                    response = GetResponseFromModel(model_to_use, api_key, BuildQualityRepairPrompt(VAR_REN_SYS_PROMPT), prompt_request.prompt);
                }

                if (response.empty()) {
                    ThreadLogMessage(LOG_PATH, 3, "[BinaryLens] No model response for 0x%a; skipping apply.\n", function_ea);
                }
                else {
                    RenameVars apply_request;
                    apply_request.rename_context.func_ea = function_ea;
                    apply_request.rename_context.model_response = std::move(response);
                    apply_request.rename_context.rename_vars = true;
                    execute_sync(apply_request, MFF_WRITE);
                    var_rename_end = false;
                    recovered_context[function_ea] = BuildRecoveredCalleeContext(function_ea, apply_request.rename_context.model_response);
                }
            }

            for (ea_t caller_ea : graph[function_ea].callers) {
                RecoveryNode& caller = graph[caller_ea];
                if (caller.unresolved_callees > 0)
                    caller.unresolved_callees--;
                if (caller.unresolved_callees == 0)
                    ready.push(caller_ea);
            }
        }

        ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Bottom-up recovery finished: %zu functions processed.\n", processed.size());
        var_rename_end = true;
        recovery_graph_running = false;
    }).detach();
}

bool RecoverCurrentFunction(TWidget* t_widget) {
    return RenameVariables(t_widget);
}

bool RecoverCurrentCallTree(TWidget* t_widget) {
    if (!t_widget)
        t_widget = get_current_widget();
    vdui_t* vdui = t_widget ? get_widget_vdui(t_widget) : nullptr;
    if (!vdui || !vdui->cfunc) {
        LogMessage(LOG_PATH, 3, "[BinaryLens] Open a Hex-Rays pseudocode view first.\n");
        return false;
    }

    std::map<ea_t, RecoveryNode> graph;
    if (!BuildRecoveryGraph(RecoveryScope::ReachableCallTree, vdui->cfunc->entry_ea, &graph)) {
        LogMessage(LOG_PATH, 3, "[BinaryLens] No recoverable internal call tree found.\n");
        return false;
    }
    StartRecoveryGraph(std::move(graph), RecoveryScope::ReachableCallTree);
    return true;
}

bool RecoverEntireBinary() {
    std::map<ea_t, RecoveryNode> graph;
    if (!BuildRecoveryGraph(RecoveryScope::EntireBinary, BADADDR, &graph)) {
        LogMessage(LOG_PATH, 3, "[BinaryLens] No recoverable functions found in the binary.\n");
        return false;
    }
    StartRecoveryGraph(std::move(graph), RecoveryScope::EntireBinary);
    return true;
}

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
    func += GetStructAccessContext(pseudocode);
    func += GetLocalStorageContext(vdui->cfunc);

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
        if (!model_response.empty() && IsWeakRecoveryResponse(model_response)) {
            ThreadLogMessage(LOG_PATH, 1, "[BinaryLens] Low-signal response; requesting evidence-grounded repair.\n");
            model_response = GetResponseFromModel(
                model_to_use,
                api_key,
                BuildQualityRepairPrompt(VAR_REN_SYS_PROMPT),
                func
            );
        }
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
        
        std::string clean_answer = CleanModelText(answer);
        LogMessage(LOG_PATH, 1, "\n==================== Q&A ====================\nQuestion: %s\n\nAnswer:\n%s\n=============================================\n", question.c_str(), clean_answer.c_str());

        header = "=== BinaryLens AI Response ===\n\nQuestion:\n" + question + "\n\nAnswer:\n\n" + clean_answer;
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
    func_code += GetLogicBlockContext(func_ptr);
    func_code += GetStructAccessContext(pseudocode);
    func_code += GetLocalStorageContext(vdui->cfunc);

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
