cmake_minimum_required(VERSION 3.16)
project(silkroad_smc VERSION 0.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(smc STATIC
    src/logging/logging.cpp
    src/net/connector.cpp
    src/net/packet.cpp
    src/security/blowfish.cpp
    src/security/md5.cpp
    src/security/sro_security.cpp
    src/smc/cli.cpp
    src/smc/link.cpp
    src/smc/multipart.cpp
    src/smc/plugins/cas.cpp
    src/smc/plugins/cas_verbs.cpp
    src/smc/plugins/concurrent_user_log.cpp
    src/smc/plugins/concurrent_user_log_verbs.cpp
    src/smc/plugins/module_patch.cpp
    src/smc/plugins/module_patch_verbs.cpp
    src/smc/plugins/notice.cpp
    src/smc/plugins/notice_verbs.cpp
    src/smc/plugins/security.cpp
    src/smc/plugins/security_verbs.cpp
    src/smc/plugins/server_control.cpp
    src/smc/plugins/server_control_verbs.cpp
    src/smc/plugins/sr_notice.cpp
    src/smc/plugins/sr_notice_verbs.cpp
    src/smc/plugins/sr_scheduler.cpp
    src/smc/plugins/sr_scheduler_verbs.cpp
    src/smc/plugins/sr_statistics.cpp
    src/smc/plugins/sr_statistics_verbs.cpp
    src/smc/plugins/sr_user_data.cpp
    src/smc/plugins/sr_user_data_verbs.cpp
    src/smc/plugins/sr_user_edit.cpp
    src/smc/plugins/sr_user_edit_verbs.cpp
    src/smc/plugins/sr_user_log.cpp
    src/smc/plugins/sr_user_log_verbs.cpp
    src/smc/plugins/sr_user_punishment.cpp
    src/smc/plugins/sr_user_punishment_verbs.cpp
    src/smc/plugins/user_control.cpp
    src/smc/plugins/user_control_verbs.cpp
    src/smc/version.cpp
)
target_include_directories(smc PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src/logging
    ${CMAKE_CURRENT_SOURCE_DIR}/src/net
    ${CMAKE_CURRENT_SOURCE_DIR}/src/security
    ${CMAKE_CURRENT_SOURCE_DIR}/src/smc
    ${CMAKE_CURRENT_SOURCE_DIR}/src/smc/plugins
)
if(MSVC)
    target_compile_options(smc PRIVATE /W3)
else()
    target_compile_options(smc PRIVATE -Wall -Wextra)
endif()
if(WIN32)
    target_link_libraries(smc PUBLIC ws2_32)
endif()
if(WIN32)
    target_link_libraries(smc PUBLIC bcrypt)
endif()

add_executable(smc_console src/smc/smc_main.cpp)
target_link_libraries(smc_console PRIVATE smc)
set_target_properties(smc_console PROPERTIES OUTPUT_NAME smc)
if(MSVC)
    target_compile_options(smc_console PRIVATE /W3)
endif()

enable_testing()
add_executable(smc_tests tests/smc_tests_main.cpp)
target_link_libraries(smc_tests PRIVATE smc)
if(MSVC)
    target_compile_options(smc_tests PRIVATE /W3)
endif()
add_test(NAME smc_tests COMMAND smc_tests)

add_executable(blowfish_tests tests/blowfish_tests.cpp)
target_link_libraries(blowfish_tests PRIVATE smc)
if(MSVC)
    target_compile_options(blowfish_tests PRIVATE /W3)
endif()
add_test(NAME blowfish_tests COMMAND blowfish_tests)

add_executable(md5_tests tests/md5_tests.cpp)
target_link_libraries(md5_tests PRIVATE smc)
if(MSVC)
    target_compile_options(md5_tests PRIVATE /W3)
endif()
add_test(NAME md5_tests COMMAND md5_tests)

add_executable(packet_tests tests/packet_tests.cpp)
target_link_libraries(packet_tests PRIVATE smc)
if(MSVC)
    target_compile_options(packet_tests PRIVATE /W3)
endif()
add_test(NAME packet_tests COMMAND packet_tests)

add_executable(test_smc_cas tests/test_smc_cas.cpp tests/test_smc_cas_main.cpp)
target_link_libraries(test_smc_cas PRIVATE smc)
if(MSVC)
    target_compile_options(test_smc_cas PRIVATE /W3)
endif()
add_test(NAME test_smc_cas COMMAND test_smc_cas)

add_executable(test_smc_concurrent_user_log tests/test_smc_concurrent_user_log.cpp tests/test_smc_concurrent_user_log_main.cpp)
target_link_libraries(test_smc_concurrent_user_log PRIVATE smc)
if(MSVC)
    target_compile_options(test_smc_concurrent_user_log PRIVATE /W3)
endif()
add_test(NAME test_smc_concurrent_user_log COMMAND test_smc_concurrent_user_log)

add_executable(test_smc_module_patch tests/test_smc_module_patch.cpp tests/test_smc_module_patch_main.cpp)
target_link_libraries(test_smc_module_patch PRIVATE smc)
if(MSVC)
    target_compile_options(test_smc_module_patch PRIVATE /W3)
endif()
add_test(NAME test_smc_module_patch COMMAND test_smc_module_patch)

add_executable(test_smc_notice tests/test_smc_notice.cpp tests/test_smc_notice_main.cpp)
target_link_libraries(test_smc_notice PRIVATE smc)
if(MSVC)
    target_compile_options(test_smc_notice PRIVATE /W3)
endif()
add_test(NAME test_smc_notice COMMAND test_smc_notice)

add_executable(test_smc_security tests/test_smc_security.cpp tests/test_smc_security_main.cpp)
target_link_libraries(test_smc_security PRIVATE smc)
if(MSVC)
    target_compile_options(test_smc_security PRIVATE /W3)
endif()
add_test(NAME test_smc_security COMMAND test_smc_security)

add_executable(test_smc_server_control tests/test_smc_server_control.cpp tests/test_smc_server_control_main.cpp)
target_link_libraries(test_smc_server_control PRIVATE smc)
if(MSVC)
    target_compile_options(test_smc_server_control PRIVATE /W3)
endif()
add_test(NAME test_smc_server_control COMMAND test_smc_server_control)

add_executable(test_smc_sr_notice tests/test_smc_sr_notice.cpp tests/test_smc_sr_notice_main.cpp)
target_link_libraries(test_smc_sr_notice PRIVATE smc)
if(MSVC)
    target_compile_options(test_smc_sr_notice PRIVATE /W3)
endif()
add_test(NAME test_smc_sr_notice COMMAND test_smc_sr_notice)

add_executable(test_smc_sr_scheduler tests/test_smc_sr_scheduler.cpp tests/test_smc_sr_scheduler_main.cpp)
target_link_libraries(test_smc_sr_scheduler PRIVATE smc)
if(MSVC)
    target_compile_options(test_smc_sr_scheduler PRIVATE /W3)
endif()
add_test(NAME test_smc_sr_scheduler COMMAND test_smc_sr_scheduler)

add_executable(test_smc_sr_statistics tests/test_smc_sr_statistics.cpp tests/test_smc_sr_statistics_main.cpp)
target_link_libraries(test_smc_sr_statistics PRIVATE smc)
if(MSVC)
    target_compile_options(test_smc_sr_statistics PRIVATE /W3)
endif()
add_test(NAME test_smc_sr_statistics COMMAND test_smc_sr_statistics)

add_executable(test_smc_sr_user_data tests/test_smc_sr_user_data.cpp tests/test_smc_sr_user_data_main.cpp)
target_link_libraries(test_smc_sr_user_data PRIVATE smc)
if(MSVC)
    target_compile_options(test_smc_sr_user_data PRIVATE /W3)
endif()
add_test(NAME test_smc_sr_user_data COMMAND test_smc_sr_user_data)

add_executable(test_smc_sr_user_edit tests/test_smc_sr_user_edit.cpp tests/test_smc_sr_user_edit_main.cpp)
target_link_libraries(test_smc_sr_user_edit PRIVATE smc)
if(MSVC)
    target_compile_options(test_smc_sr_user_edit PRIVATE /W3)
endif()
add_test(NAME test_smc_sr_user_edit COMMAND test_smc_sr_user_edit)

add_executable(test_smc_sr_user_log tests/test_smc_sr_user_log.cpp tests/test_smc_sr_user_log_main.cpp)
target_link_libraries(test_smc_sr_user_log PRIVATE smc)
if(MSVC)
    target_compile_options(test_smc_sr_user_log PRIVATE /W3)
endif()
add_test(NAME test_smc_sr_user_log COMMAND test_smc_sr_user_log)

add_executable(test_smc_sr_user_punishment tests/test_smc_sr_user_punishment.cpp tests/test_smc_sr_user_punishment_main.cpp)
target_link_libraries(test_smc_sr_user_punishment PRIVATE smc)
if(MSVC)
    target_compile_options(test_smc_sr_user_punishment PRIVATE /W3)
endif()
add_test(NAME test_smc_sr_user_punishment COMMAND test_smc_sr_user_punishment)

add_executable(test_smc_user_control tests/test_smc_user_control.cpp tests/test_smc_user_control_main.cpp)
target_link_libraries(test_smc_user_control PRIVATE smc)
if(MSVC)
    target_compile_options(test_smc_user_control PRIVATE /W3)
endif()
add_test(NAME test_smc_user_control COMMAND test_smc_user_control)
