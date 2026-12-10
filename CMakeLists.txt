cmake_minimum_required(VERSION 3.16)
project(silkroad_smc VERSION 0.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(smc STATIC
    src/smc/version.cpp
)
target_include_directories(smc PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src/smc
)
if(MSVC)
    target_compile_options(smc PRIVATE /W3)
else()
    target_compile_options(smc PRIVATE -Wall -Wextra)
endif()

enable_testing()
add_executable(smc_tests tests/smc_tests_main.cpp)
target_link_libraries(smc_tests PRIVATE smc)
if(MSVC)
    target_compile_options(smc_tests PRIVATE /W3)
endif()
add_test(NAME smc_tests COMMAND smc_tests)
