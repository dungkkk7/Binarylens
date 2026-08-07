#include <fstream>
#include <thread>
#include <string>
#include <iostream>
#include <sstream>

#include "../helper/httplib.h"
#include "../helper/helper.h"
#include "action_handler.h"
#include "plugin.h"

#include <idp.hpp>
#include <ida.hpp>
#include <loader.hpp>
#include <kernwin.hpp>
#include <funcs.hpp>
#include <name.hpp>
#include <hexrays.hpp>

TWidget* widget;

bool HandleAnalysisActions(const char* action_name) {
    if (strcmp(action_name, "recover_current") == 0) {
        if (var_rename_end && !recovery_graph_running.load())
            return RecoverCurrentFunction(widget);
    }
    else if (strcmp(action_name, "recover_call_tree") == 0) {
        if (var_rename_end && !recovery_graph_running.load())
            return RecoverCurrentCallTree(widget);
    }
    else if (strcmp(action_name, "recover_binary") == 0) {
        if (var_rename_end && !recovery_graph_running.load())
            return RecoverEntireBinary();
    }
    else if (strcmp(action_name, "ask_question") == 0) {
        return AskFunctionQuestion(widget);
    }
    else if (strcmp(action_name, "about") == 0) {
        info("BinaryLens - an IDA plugin that uses language models to speed up binary analysis."
            "\n\nFind more info at github.com/dungkkk7/Binarylens.\n\nv1.0.1 (Linux IDA 9.3 Pro edition)\n"
        );
    }

    return true;
}

bool HandleModelActions(const char* action_name) {
    const char* sub_key = "SOFTWARE\\BinaryLensPlugin";
    WriteRegistryData(sub_key, "model_to_use", action_name);
    return true;
}

bool HandleApiKeyActions(const char* action_name) {
    qstring key;
    bool input = ask_str(&key, 0, "Enter your API key:");

    std::string key_str = key.c_str();

    if (!input || key_str.empty())
        return true;

    TrimStr(key_str);

    const char* sub_key = "SOFTWARE\\BinaryLensPlugin";
    WriteRegistryData(sub_key, action_name, key_str.c_str());

    return true;
}

class FunctionActionHandler : public action_handler_t {
public:
    bool (*func)(const char*);

    FunctionActionHandler(bool (*f)(const char*)) {
        func = f;
    }

    virtual int idaapi activate(action_activation_ctx_t* ctx) override {
        if (func) {
            std::string action_name = ctx->action;
            RemoveSubstring(action_name, "BinaryLens:");
            return func(action_name.c_str()) ? 1 : 0;
        }
        return 0;
    }

    virtual action_state_t idaapi update(action_update_ctx_t*) override {
        return AST_ENABLE_ALWAYS;
    }
};

FunctionActionHandler analysis_handler(HandleAnalysisActions);
FunctionActionHandler model_handler(HandleModelActions);
FunctionActionHandler api_key_handler(HandleApiKeyActions);

// Action descriptors
const action_desc_t recover_current_action = ACTION_DESC_LITERAL(
    "BinaryLens:recover_current",
    "Recover Current Function",
    &analysis_handler,
    nullptr,
    nullptr,
    -1
);

const action_desc_t recover_call_tree_action = ACTION_DESC_LITERAL(
    "BinaryLens:recover_call_tree",
    "Recover Current Call Tree (Bottom-Up)",
    &analysis_handler,
    nullptr,
    nullptr,
    -1
);

const action_desc_t recover_binary_action = ACTION_DESC_LITERAL(
    "BinaryLens:recover_binary",
    "Recover Entire Binary (Bottom-Up)",
    &analysis_handler,
    nullptr,
    nullptr,
    -1
);

const action_desc_t ask_question_action = ACTION_DESC_LITERAL(
    "BinaryLens:ask_question",
    "Ask custom question about function...",
    &analysis_handler,
    nullptr,
    nullptr,
    -1
);

const action_desc_t ag_gemini_3_flash_agent_action = ACTION_DESC_LITERAL(
    "BinaryLens:ag/gemini-3-flash-agent",
    "ag/gemini-3-flash-agent (Local http://localhost:20128/v1)",
    &model_handler,
    nullptr,
    nullptr,
    -1
);

const action_desc_t gemini_25_pro_action = ACTION_DESC_LITERAL(
    "BinaryLens:gemini-2.5-pro",
    "Gemini-2.5-Pro",
    &model_handler,
    nullptr,
    nullptr,
    -1
);

const action_desc_t gemini_api_action = ACTION_DESC_LITERAL(
    "BinaryLens:gemini_api_key",
    "Set API key",
    &api_key_handler,
    nullptr,
    nullptr,
    -1
);

const action_desc_t deepseek_chat_action = ACTION_DESC_LITERAL(
    "BinaryLens:deepseek-chat",
    "Deepseek-chat",
    &model_handler,
    nullptr,
    nullptr,
    -1
);

const action_desc_t deepseek_api_action = ACTION_DESC_LITERAL(
    "BinaryLens:deepseek_api_key",
    "Set API key",
    &api_key_handler,
    nullptr,
    nullptr,
    -1
);

const action_desc_t gpt_5_action = ACTION_DESC_LITERAL(
    "BinaryLens:gpt-5",
    "GPT-5",
    &model_handler,
    nullptr,
    nullptr,
    -1
);

const action_desc_t openai_api_action = ACTION_DESC_LITERAL(
    "BinaryLens:openai_api_key",
    "Set API key",
    &api_key_handler,
    nullptr,
    nullptr,
    -1
);

const action_desc_t about_action = ACTION_DESC_LITERAL(
    "BinaryLens:about",
    "About",
    &analysis_handler,
    nullptr,
    nullptr,
    -1
);

ssize_t idaapi WidgetPopupCallback(void* user_data, int notification_code, va_list va) {
    if (notification_code == ui_populating_widget_popup) {
        TWidget* t_widget = va_arg(va, TWidget*);
        TPopupMenu* popup = va_arg(va, TPopupMenu*);
        if (get_widget_type(t_widget) == BWN_PSEUDOCODE) {
            widget = t_widget;

            attach_action_to_popup(t_widget, popup, "BinaryLens:recover_current", "BinaryLens/", SETMENU_APP);
            attach_action_to_popup(t_widget, popup, "BinaryLens:recover_call_tree", "BinaryLens/", SETMENU_APP);
            attach_action_to_popup(t_widget, popup, "BinaryLens:ask_question", "BinaryLens/", SETMENU_APP);
        }
    }
    return 0;
}

plugmod_t* idaapi init() {
    DeleteTempFile(LOG_PATH);

    if (!register_action(recover_current_action)           ||
        !register_action(recover_call_tree_action)         ||
        !register_action(recover_binary_action)            ||
        !register_action(ask_question_action)              ||
        !register_action(about_action)                     ||
        !register_action(ag_gemini_3_flash_agent_action)   ||
        !register_action(gemini_25_pro_action)             ||
        !register_action(deepseek_chat_action)             ||
        !register_action(gpt_5_action)                     ||
        !register_action(gemini_api_action)                ||
        !register_action(deepseek_api_action)              ||
        !register_action(openai_api_action)) {

        LogMessage(LOG_PATH, true, "[BinaryLens] ERROR: Failed to register actions.\n");
        return PLUGIN_SKIP;
    }

    std::string model_to_use;
    if (!ReadRegistryData("SOFTWARE\\BinaryLensPlugin", "model_to_use", model_to_use)) {
        WriteRegistryData("SOFTWARE\\BinaryLensPlugin", "model_to_use", "ag/gemini-3-flash-agent");
    }

    // Create submenu in Edit menu
    if (!create_menu(ACTION_NAME, "BinaryLens", "Edit/")) {
        LogMessage(LOG_PATH, true, "[BinaryLens] ERROR: Failed to create Edit menu container\n");
        return PLUGIN_SKIP;
    }

    // Attach options to edit menu
    attach_action_to_menu("Edit/" ACTION_NAME "/", "BinaryLens:recover_current", SETMENU_APP);
    attach_action_to_menu("Edit/" ACTION_NAME "/", "BinaryLens:recover_call_tree", SETMENU_APP);
    attach_action_to_menu("Edit/" ACTION_NAME "/", "BinaryLens:recover_binary", SETMENU_APP);
    attach_action_to_menu("Edit/" ACTION_NAME "/", "BinaryLens:ask_question", SETMENU_APP);

    attach_action_to_menu("Edit/" ACTION_NAME "/Select model/", "BinaryLens:ag/gemini-3-flash-agent", SETMENU_APP);
    attach_action_to_menu("Edit/" ACTION_NAME "/Select model/Gemini/", "BinaryLens:gemini-2.5-pro", SETMENU_APP);
    attach_action_to_menu("Edit/" ACTION_NAME "/Select model/Gemini/", "BinaryLens:gemini_api_key", SETMENU_APP);

    attach_action_to_menu("Edit/" ACTION_NAME "/Select model/Deepseek/", "BinaryLens:deepseek-chat", SETMENU_APP);
    attach_action_to_menu("Edit/" ACTION_NAME "/Select model/Deepseek/", "BinaryLens:deepseek_api_key", SETMENU_APP);

    attach_action_to_menu("Edit/" ACTION_NAME "/Select model/OpenAI/", "BinaryLens:gpt-5", SETMENU_APP);
    attach_action_to_menu("Edit/" ACTION_NAME "/Select model/OpenAI/", "BinaryLens:openai_api_key", SETMENU_APP);

    attach_action_to_menu("Edit/" ACTION_NAME "/", "BinaryLens:about", SETMENU_APP);

    // Hook for popup menus
    hook_to_notification_point(HT_UI, WidgetPopupCallback, nullptr);

    return PLUGIN_KEEP;
}

void idaapi term() {
    unhook_from_notification_point(HT_UI, WidgetPopupCallback, nullptr);

    unregister_action("BinaryLens:recover_current");
    unregister_action("BinaryLens:recover_call_tree");
    unregister_action("BinaryLens:recover_binary");
    unregister_action("BinaryLens:ask_question");
    unregister_action("BinaryLens:ag/gemini-3-flash-agent");
    unregister_action("BinaryLens:gemini-2.5-pro");
    unregister_action("BinaryLens:gemini_api_key");
    unregister_action("BinaryLens:deepseek-chat");
    unregister_action("BinaryLens:deepseek_api_key");
    unregister_action("BinaryLens:gpt-5");
    unregister_action("BinaryLens:openai_api_key");
    unregister_action("BinaryLens:about");
}

bool idaapi run(size_t) {
    int choice = ask_buttons(
        "~C~urrent Function",
        "Current ~C~all Tree",
        "Entire ~B~inary",
        ASKBTN_YES,
        "BinaryLens - Select Analysis Mode:\n\nChoose an analysis action to execute:"
    );

    if (choice == ASKBTN_YES) {
        if (var_rename_end && !recovery_graph_running.load())
            RecoverCurrentFunction(widget);
    }
    else if (choice == ASKBTN_NO) {
        if (var_rename_end && !recovery_graph_running.load())
            RecoverCurrentCallTree(widget);
    }
    else if (choice == ASKBTN_CANCEL) {
        if (var_rename_end && !recovery_graph_running.load())
            RecoverEntireBinary();
    }

    return true;
}
