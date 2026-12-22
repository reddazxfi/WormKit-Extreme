cmake_minimum_required(VERSION 3.15)
project(wkNewWave)

set(CMAKE_CXX_STANDARD 17)

link_directories(lib)
include_directories(include)
add_library(wkNewWave SHARED src/dllmain.cpp include/sigscanner.h)

target_link_libraries(wkNewWave libMinHook-x86-v141-mt)
