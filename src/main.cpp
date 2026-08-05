#include <iostream>

#include "plugin/action_handler.h"

#include <hexrays.hpp>

extern "C" __attribute__((visibility("default"))) plugin_t PLUGIN = {
    IDP_INTERFACE_VERSION,
    PLUGIN_PROC,
    init,
    term,
    run,
    "",
    "",
    "BinaryLens",
    0
};