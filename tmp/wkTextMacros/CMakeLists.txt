cmake_minimum_required(VERSION 3.15)
project(wkTextMacros)

set(CMAKE_CXX_STANDARD 17)

link_directories(lib)
include_directories(include)
add_library(wkTextMacros SHARED
        src/dllmain.cpp
        include/sigscanner.h
        )
set_property(TARGET wkTextMacros PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
target_link_libraries(wkTextMacros libMinHook-x86-v141-mt)
