cmake_minimum_required(VERSION 3.16)
project(BinaryLens LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

set(IDA_SDK_DIR "/opt/ida-pro-9.3/ida-sdk" CACHE PATH "Path to IDA SDK")
set(IDA_DIR "/opt/ida-pro-9.3" CACHE PATH "Path to IDA Pro installation")

include_directories(
    ${IDA_SDK_DIR}/src/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src/helper
    ${CMAKE_CURRENT_SOURCE_DIR}/src/plugin
)

add_compile_definitions(__LINUX__ __EA64__)

find_package(OpenSSL REQUIRED)

set(SOURCES
    src/main.cpp
    src/plugin/action_handler.cpp
    src/plugin/plugin.cpp
    src/helper/helper.cpp
)

add_library(BinaryLens SHARED ${SOURCES})

target_link_libraries(BinaryLens PRIVATE
    OpenSSL::SSL
    OpenSSL::Crypto
    ${IDA_DIR}/libida.so
    pthread
    dl
)

set_target_properties(BinaryLens PROPERTIES
    PREFIX ""
    SUFFIX ".so"
)
