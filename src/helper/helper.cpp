#include <fstream>
#include <thread>
#include <string>
#include <iostream>
#include <sstream>
#include <chrono>
#include <algorithm>
#include <cctype>
#include <unistd.h>
#include <cstdlib>
#include <cstring>
#include <cstdarg>

#include "httplib.h"
#include "json.hpp"
#include "helper.h"

#include <idp.hpp>
#include <ida.hpp>
#include <loader.hpp>
#include <kernwin.hpp>
#include <funcs.hpp>
#include <name.hpp>
#include <hexrays.hpp>
#include <registry.hpp>

std::string GetTempFilePath(const char* prefix) {
    char tpath[256];
    qsnprintf(tpath, sizeof(tpath), "/tmp/binarylens_%s_XXXXXX", prefix ? prefix : "tmp");
    int fd = mkstemp(tpath);
    if (fd != -1) {
        close(fd);
        return std::string(tpath);
    }
    return std::string("/tmp/binarylens_") + (prefix ? prefix : "tmp") + ".tmp";
}

void DeleteTempFile(const std::string& filepath) {
    if (!filepath.empty()) {
        unlink(filepath.c_str());
    }
}

std::string ReadIniValue(const std::string& filepath, const std::string& section, const std::string& key, const std::string& default_value) {
    std::ifstream file(filepath);
    if (!file.is_open()) return default_value;
    std::string line;
    std::string current_section;
    std::string target_section = "[" + section + "]";

    while (std::getline(file, line)) {
        TrimStr(line);
        if (line.empty() || line[0] == ';' || line[0] == '#') continue;
        if (line.front() == '[' && line.back() == ']') {
            current_section = line;
            continue;
        }
        if (current_section == target_section) {
            size_t eq = line.find('=');
            if (eq != std::string::npos) {
                std::string k = line.substr(0, eq);
                TrimStr(k);
                if (k == key) {
                    std::string v = line.substr(eq + 1);
                    TrimStr(v);
                    return v;
                }
            }
        }
    }
    return default_value;
}

std::vector<std::pair<std::string, std::string>> ReadIniSection(const std::string& filepath, const std::string& section) {
    std::vector<std::pair<std::string, std::string>> result;
    std::ifstream file(filepath);
    if (!file.is_open()) return result;

    std::string line;
    std::string current_section;
    std::string target_section = "[" + section + "]";

    while (std::getline(file, line)) {
        TrimStr(line);
        if (line.empty() || line[0] == ';' || line[0] == '#') continue;
        if (line.front() == '[' && line.back() == ']') {
            current_section = line;
            continue;
        }
        if (current_section == target_section) {
            size_t eq = line.find('=');
            if (eq != std::string::npos) {
                std::string k = line.substr(0, eq);
                std::string v = line.substr(eq + 1);
                TrimStr(k);
                TrimStr(v);
                if (!k.empty() && !v.empty()) {
                    result.push_back({k, v});
                }
            }
        }
    }
    return result;
}


std::string GetResponseFromModel(
    std::string model,
    std::string api_key,
    std::string system_prompt,
    std::string user_prompt
) {
    std::string base_url;
    std::string chat_endpoint;
    int max_token_len = 1000000;

    nlohmann::json body = {
        {"model", model},
        {"stream", false},
        {"messages", {
            {{"role", "system"}, {"content", system_prompt}},
            {{"role", "user"}, {"content", user_prompt}}
        }}
    };

    if (ContainsSubstring(model, "ag/gemini-3-flash-agent") || ContainsSubstring(model, "localhost") || ContainsSubstring(model, "20128")) {
        base_url = "http://127.0.0.1:20128";
        chat_endpoint = "/v1/chat/completions";
        max_token_len = 1000000;
    }
    else if (ContainsSubstring(model, "gemini")) {
        base_url = "https://generativelanguage.googleapis.com";
        chat_endpoint = "/v1beta/openai/chat/completions";
        max_token_len = 950000;
    }
    else if (ContainsSubstring(model, "deepseek")) {
        base_url = "https://api.deepseek.com";
        chat_endpoint = "/v1/chat/completions";
        max_token_len = 127000;

        body["max_tokens"] = 8192;
    }
    else if (ContainsSubstring(model, "gpt")) {
        base_url = "https://api.openai.com";
        chat_endpoint = "/v1/chat/completions";
        max_token_len = 270000;
    }
    else {
        // Default to local server http://localhost:20128/v1
        base_url = "http://127.0.0.1:20128";
        chat_endpoint = "/v1/chat/completions";
        max_token_len = 1000000;
    }

    int estimated_token_len = static_cast<int>(user_prompt.length() / 2.31);
    ThreadLogMessage(LOG_PATH, 0, "Estimated token length of the request: %d\n", estimated_token_len);

    if (estimated_token_len > max_token_len) {
        ThreadLogMessage(LOG_PATH, 3, "The given request is too large for the selected model (%s). "
            "Please choose a smaller binary or function.\n", model.c_str()
        );
        return std::string();
    }

    httplib::Client cli(base_url);
    cli.set_read_timeout(1200, 0);
    cli.set_write_timeout(600, 0);

    ThreadLogMessage(LOG_PATH, 0, "Client created for URL: %s\n", base_url.c_str());

    httplib::Headers headers = {
        {"Content-Type", "application/json"}
    };
    if (!api_key.empty()) {
        headers.emplace("Authorization", "Bearer " + api_key);
    }

    cli.set_default_headers(headers);

    auto dumpped_body = body.dump();

    ThreadLogMessage(LOG_PATH, 0, "Body dumped successfully\n");

    auto res = cli.Post(chat_endpoint.c_str(), dumpped_body, "application/json");

    ThreadLogMessage(LOG_PATH, 0, "Request sent to endpoint: %s\n", chat_endpoint.c_str());

    if (!res) {
        ThreadLogMessage(LOG_PATH, 3, "Failed to get a response from the model (%s). "
            "Please check connection and try again.\n", model.c_str()
        );
        return std::string();
    }

    if (res->status != 200) {
        nlohmann::json error_data;
        try {
            error_data = nlohmann::json::parse(res->body);

            std::string error_message;
            if (error_data.is_array())
                error_message = error_data[0]["error"]["message"];
            else
                error_message = error_data["error"]["message"];

            ThreadLogMessage(LOG_PATH, 3, "Request to (%s) rejected, with error:"
                "\n\n%s\n", model.c_str(), error_message.c_str()
            );
        }
        catch (const std::exception& e) {
            ThreadLogMessage(LOG_PATH, 3, "Failed to get a response from the model. "
                "Please try again later. Failed with status (%d).\n", res->status
            );
            ThreadLogMessage(LOG_PATH, 0, "Response JSON:\n%s\n", res->body.c_str());
        }
        return std::string();
    }

    nlohmann::json data;
    std::string model_response;

    try {
        data = nlohmann::json::parse(res->body);
        model_response = data["choices"][0]["message"]["content"];
    }
    catch (const std::exception& e) {
        ThreadLogMessage(LOG_PATH, 3, "Failed to get a response from the model. "
            "Model request was rejected unexpectedly. Please try again later.\n"
        );
        ThreadLogMessage(LOG_PATH, 0, "Response JSON:\n%s\n", res->body.c_str());
        return std::string();
    }

    return model_response;
}

bool LogMessage(const char* path, int display_type, const char* format, ...) {
    va_list args;
    va_start(args, format);

    va_list args_copy;
    va_copy(args_copy, args);
    int len = qvsnprintf(NULL, 0, format, args_copy);
    va_end(args_copy);

    if (len < 0) {
        msg("[BinaryLens] WARNING: Failed to format log string\n");
        va_end(args);
        return false;
    }

    char* buf = (char*)malloc(len + 1);
    if (!buf) {
        msg("[BinaryLens] WARNING: Memory allocation failed for log string\n");
        va_end(args);
        return false;
    }

    qvsnprintf(buf, len + 1, format, args);
    va_end(args);

    FILE* logfile = qfopen(path, "a");
    if (!logfile) {
        msg("[BinaryLens] WARNING: Failed to open log file\n");
        free(buf);
        return false;
    }

    qfprintf(logfile, "%s", buf);

    if (display_type == 1)
        msg("%s", buf);
    if (display_type == 2)
        info("%s", buf);
    if (display_type == 3)
        warning("%s", buf);

    qfclose(logfile);
    free(buf);

    return true;
}

class LogMsgInMain : public exec_request_t {
public:
    int display_type;
    char* msg;

    ssize_t execute() override {
        LogMessage(LOG_PATH, display_type, "%s", msg);
        free(msg);
        return 0;
    }
};

bool ThreadLogMessage(const char* path, int display_type, const char* format, ...) {
    va_list args;
    va_start(args, format);

    va_list args_copy;
    va_copy(args_copy, args);
    int len = qvsnprintf(NULL, 0, format, args_copy);
    va_end(args_copy);

    if (len < 0) {
        msg("[BinaryLens] WARNING: Failed to format log string\n");
        va_end(args);
        return false;
    }

    char* buf = (char*)malloc(len + 1);
    if (!buf) {
        msg("[BinaryLens] WARNING: Memory allocation failed for log string\n");
        va_end(args);
        return false;
    }

    qvsnprintf(buf, len + 1, format, args);
    va_end(args);

    LogMsgInMain LogMsgInMain;
    LogMsgInMain.display_type = display_type;
    LogMsgInMain.msg = buf;

    execute_sync(LogMsgInMain, MFF_WRITE);

    return true;
}

bool WriteRegistryData(const char* sub_key, const char* value_name, const char* data_to_write) {
    reg_str_set(value_name, sub_key, data_to_write);
    return true;
}

bool ReadRegistryData(const char* sub_key, const char* value_name, std::string& read_data) {
    qstring buf;
    if (reg_str_get(&buf, value_name, sub_key) && !buf.empty()) {
        read_data = buf.c_str();
        return true;
    }
    return false;
}

std::string WrapText(const std::string& text, size_t max_line_length) {
    std::istringstream input(text);
    std::ostringstream output;
    std::string line;

    while (std::getline(input, line)) {
        std::istringstream words(line);
        std::string word;
        std::string currentLine;

        while (words >> word) {
            if (currentLine.empty()) {
                currentLine = word;
            }
            else if (currentLine.size() + 1 + word.size() <= max_line_length) {
                currentLine += " " + word;
            }
            else {
                output << currentLine << "\n";
                currentLine = word;
            }
        }
        output << currentLine << "\n";
    }

    return output.str();
}

bool SaveFileContent(const std::string& filepath, const std::string& content) {
    std::ofstream file(filepath, std::ios::binary);
    if (!file.is_open()) {
        LogMessage(LOG_PATH, 3, "Failed to open file for writing: %s\n", filepath.c_str());
        return false;
    }

    file.write(content.data(), content.size());
    if (!file) {
        LogMessage(LOG_PATH, 3, "Failed to write to file: %s\n", filepath.c_str());
        return false;
    }

    return true;
}

std::string GetFileContent(const std::string& filepath) {
    std::ifstream file(filepath, std::ios::binary);
    if (!file.is_open()) {
        LogMessage(LOG_PATH, 3, "Failed to open file: %s\n", filepath.c_str());
        return std::string();
    }

    std::stringstream buffer;
    buffer << file.rdbuf();
    std::string file_content = buffer.str();

    if (file_content.empty()) {
        LogMessage(LOG_PATH, 3, "File is empty: %s\n", filepath.c_str());
        return std::string();
    }

    return file_content;
}

void ltrim(std::string& s) {
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), [](unsigned char ch) {
        return !std::isspace(ch);
        }));
}

void rtrim(std::string& s) {
    s.erase(std::find_if(s.rbegin(), s.rend(), [](unsigned char ch) {
        return !std::isspace(ch);
        }).base(), s.end());
}

void TrimStr(std::string& s) {
    ltrim(s);
    rtrim(s);
}

void RemoveSubstring(std::string& str, const std::string& target) {
    size_t pos;
    while ((pos = str.find(target)) != std::string::npos) {
        str.erase(pos, target.length());
    }
}

bool ContainsSubstring(const std::string& str, const std::string& target) {
    return str.find(target) != std::string::npos;
}