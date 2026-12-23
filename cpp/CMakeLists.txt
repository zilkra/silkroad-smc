cmake_minimum_required(VERSION 3.16)
project(silkroad_smc VERSION 0.7.1 LANGUAGES CXX)

# The console, the tests and the examples are built by default only when this is the top-level project, so a parent
# project that pulls the library in with add_subdirectory gets the library alone.
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    set(_silkroad_smc_top ON)
else()
    set(_silkroad_smc_top OFF)
endif()
option(SILKROAD_SMC_BUILD_APP "Build the smc command-line console" ${_silkroad_smc_top})
option(SILKROAD_SMC_BUILD_TESTS "Build the silkroad_smc tests" ${_silkroad_smc_top})
option(SILKROAD_SMC_BUILD_EXAMPLES "Build the programs in examples/" ${_silkroad_smc_top})

function(silkroad_smc_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W3)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra)
    endif()
endfunction()

# The wire layer is the silkroad-net git submodule (it brings Threads, ws2_32 and bcrypt). A parent
# project that already has silkroad::net keeps its own.
if(NOT TARGET silkroad::net)
    set(_silkroad_net_dir ${CMAKE_CURRENT_SOURCE_DIR}/../extern/silkroad-net/cpp)
    if(NOT EXISTS ${_silkroad_net_dir}/CMakeLists.txt)
        message(FATAL_ERROR "extern/silkroad-net is empty: run `git submodule update --init`")
    endif()
    add_subdirectory(${_silkroad_net_dir} ${CMAKE_CURRENT_BINARY_DIR}/silkroad-net)
endif()

# The library: the console link and one codec per plugin.
add_library(silkroad_smc STATIC
    src/link.cpp
    src/plugins/cas.cpp
    src/plugins/concurrent_user_log.cpp
    src/plugins/module_patch.cpp
    src/plugins/notice.cpp
    src/plugins/security.cpp
    src/plugins/server_control.cpp
    src/plugins/sr_notice.cpp
    src/plugins/sr_scheduler.cpp
    src/plugins/sr_statistics.cpp
    src/plugins/sr_user_data.cpp
    src/plugins/sr_user_edit.cpp
    src/plugins/sr_user_log.cpp
    src/plugins/sr_user_punishment.cpp
    src/plugins/user_control.cpp
    src/version.cpp
)
add_library(silkroad::smc ALIAS silkroad_smc)
target_include_directories(silkroad_smc PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_compile_features(silkroad_smc PUBLIC cxx_std_17)
set_target_properties(silkroad_smc PROPERTIES CXX_EXTENSIONS OFF)
target_link_libraries(silkroad_smc PUBLIC silkroad::net)
silkroad_smc_warnings(silkroad_smc)

# The command-line verbs. They are a library of their own only because the tests use them too.
if(SILKROAD_SMC_BUILD_APP OR SILKROAD_SMC_BUILD_TESTS)
    add_library(smc_app STATIC
        app/cli.cpp
        app/plugins/cas_verbs.cpp
        app/plugins/concurrent_user_log_verbs.cpp
        app/plugins/module_patch_verbs.cpp
        app/plugins/notice_verbs.cpp
        app/plugins/security_verbs.cpp
        app/plugins/server_control_common.cpp
        app/plugins/server_control_monitor.cpp
        app/plugins/server_control_verbs.cpp
        app/plugins/sr_notice_verbs.cpp
        app/plugins/sr_scheduler_verbs.cpp
        app/plugins/sr_statistics_verbs.cpp
        app/plugins/sr_user_data_verbs.cpp
        app/plugins/sr_user_edit_verbs.cpp
        app/plugins/sr_user_log_verbs.cpp
        app/plugins/sr_user_punishment_verbs.cpp
        app/plugins/user_control_verbs.cpp
    )
    target_include_directories(smc_app PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/app)
    target_link_libraries(smc_app PUBLIC silkroad::smc)
    silkroad_smc_warnings(smc_app)
endif()

if(SILKROAD_SMC_BUILD_APP)
    add_executable(smc app/main.cpp)
    target_link_libraries(smc PRIVATE smc_app)
    silkroad_smc_warnings(smc)
endif()

if(SILKROAD_SMC_BUILD_EXAMPLES)
    add_executable(online_users examples/online_users.cpp)
    target_link_libraries(online_users PRIVATE silkroad::smc)
    silkroad_smc_warnings(online_users)
    if(MSVC)
        target_compile_definitions(online_users PRIVATE _CRT_SECURE_NO_WARNINGS)   # getenv
    endif()
endif()

if(SILKROAD_SMC_BUILD_TESTS)
    enable_testing()
    function(silkroad_smc_test name)
        add_executable(${name} ${ARGN})
        target_link_libraries(${name} PRIVATE smc_app)
        # The shared test vectors (vectors/<game build>/*.txt) are read from the source tree.
        target_compile_definitions(${name} PRIVATE SMC_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../vectors")
        silkroad_smc_warnings(${name})
        if(MSVC)
            target_compile_definitions(${name} PRIVATE _CRT_SECURE_NO_WARNINGS)   # getenv
        endif()
        add_test(NAME ${name} COMMAND ${name})
    endfunction()
    silkroad_smc_test(smc_tests tests/smc_tests_main.cpp)
    silkroad_smc_test(test_smc_cas tests/test_smc_cas.cpp tests/test_smc_cas_main.cpp)
    silkroad_smc_test(test_smc_cli tests/test_smc_cli.cpp tests/test_smc_cli_main.cpp)
    silkroad_smc_test(test_smc_concurrent_user_log tests/test_smc_concurrent_user_log.cpp tests/test_smc_concurrent_user_log_main.cpp)
    silkroad_smc_test(test_smc_link tests/test_smc_link.cpp tests/test_smc_link_main.cpp)
    silkroad_smc_test(test_smc_module_patch tests/test_smc_module_patch.cpp tests/test_smc_module_patch_main.cpp)
    silkroad_smc_test(test_smc_notice tests/test_smc_notice.cpp tests/test_smc_notice_main.cpp)
    silkroad_smc_test(test_smc_security tests/test_smc_security.cpp tests/test_smc_security_main.cpp)
    silkroad_smc_test(test_smc_server_control tests/test_smc_server_control.cpp tests/test_smc_server_control_main.cpp)
    silkroad_smc_test(test_smc_sr_notice tests/test_smc_sr_notice.cpp tests/test_smc_sr_notice_main.cpp)
    silkroad_smc_test(test_smc_sr_scheduler tests/test_smc_sr_scheduler.cpp tests/test_smc_sr_scheduler_main.cpp)
    silkroad_smc_test(test_smc_sr_statistics tests/test_smc_sr_statistics.cpp tests/test_smc_sr_statistics_main.cpp)
    silkroad_smc_test(test_smc_sr_user_data tests/test_smc_sr_user_data.cpp tests/test_smc_sr_user_data_main.cpp)
    silkroad_smc_test(test_smc_sr_user_edit tests/test_smc_sr_user_edit.cpp tests/test_smc_sr_user_edit_main.cpp)
    silkroad_smc_test(test_smc_sr_user_log tests/test_smc_sr_user_log.cpp tests/test_smc_sr_user_log_main.cpp)
    silkroad_smc_test(test_smc_sr_user_punishment tests/test_smc_sr_user_punishment.cpp tests/test_smc_sr_user_punishment_main.cpp)
    silkroad_smc_test(test_smc_user_control tests/test_smc_user_control.cpp tests/test_smc_user_control_main.cpp)
    silkroad_smc_test(test_smc_vectors tests/test_smc_vectors.cpp tests/test_smc_vectors_main.cpp)
endif()
