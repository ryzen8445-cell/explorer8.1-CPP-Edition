cmake_minimum_required(VERSION 3.20)
project(explorer81_controller LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)

add_library(explorer81_core STATIC
    src/cache_installer.cpp
    src/crash_logger.cpp
    src/log.cpp
    src/manifest.cpp
    src/sha256.cpp
    src/shell_monitor.cpp
    src/shell_switch.cpp
    src/winutil.cpp
)
target_include_directories(explorer81_core PUBLIC src)
target_compile_definitions(explorer81_core PUBLIC
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _WIN32_WINNT=0x0A00
    WINVER=0x0A00
)
target_link_libraries(explorer81_core PUBLIC
    Threads::Threads
    winhttp
    advapi32
    user32
    shell32
)

option(EXPLORER81_CORE_ONLY "Build only the testable core library/tests" OFF)

if(MSVC)
    message(FATAL_ERROR "This project is locked to w64devkit g++ (MinGW Makefiles); MSVC is not supported.")
endif()
target_compile_options(explorer81_core PUBLIC -Wall -Wextra -Wpedantic)

if(NOT EXPLORER81_CORE_ONLY)
    add_executable(explorer81_controller WIN32 src/main.cpp)
    target_link_libraries(explorer81_controller PRIVATE explorer81_core comctl32 gdi32)
    if(MINGW)
        target_link_options(explorer81_controller PRIVATE -municode)
    endif()
    configure_file(manifest.txt "${CMAKE_CURRENT_BINARY_DIR}/manifest.txt" COPYONLY)
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(explorer81_core_tests tests/test_core.cpp)
    target_link_libraries(explorer81_core_tests PRIVATE explorer81_core)
    add_test(NAME explorer81_core_tests COMMAND explorer81_core_tests)
endif()
