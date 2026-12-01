cmake_minimum_required(VERSION 3.18)

project(fermentanyl_native LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Python REQUIRED COMPONENTS Interpreter Development.Module)
find_package(pybind11 CONFIG REQUIRED)

pybind11_add_module(_native seed_search.cpp)

install(TARGETS _native DESTINATION fermentanyl)
