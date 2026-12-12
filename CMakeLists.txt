cmake_minimum_required(VERSION 3.24)
project(Solaris VERSION 0.1.0 LANGUAGES C)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
include(CTest)

option(BUILD_SHARED_LIBS "Build Solaris as a shared library" ON)
option(SOLARIS_BUILD_TESTS "Build Solaris SDK and lifecycle tests" ${PROJECT_IS_TOP_LEVEL})
option(SOLARIS_BUILD_EXAMPLES "Build the minimal C host" ${PROJECT_IS_TOP_LEVEL})
option(SOLARIS_BUILD_FUZZERS "Build coverage-guided parser targets with libFuzzer/ASan/UBSan" OFF)
option(SOLARIS_BUILD_BENCHMARKS "Build opt-in local performance investigation tools" OFF)
set(SOLARIS_SANITIZER "none" CACHE STRING "none, address, or thread")
set_property(CACHE SOLARIS_SANITIZER PROPERTY STRINGS none address thread)
if(NOT SOLARIS_SANITIZER MATCHES "^(none|address|thread)$")
    message(FATAL_ERROR "Unknown SOLARIS_SANITIZER=${SOLARIS_SANITIZER}")
endif()
if(NOT SOLARIS_SANITIZER STREQUAL "none" AND MSVC)
    message(FATAL_ERROR "This sanitizer preset requires Clang or GCC")
endif()

include(cmake/SolarisModules.cmake)
include(cmake/SolarisDependencies.cmake)
if("tls" IN_LIST solaris_enabled_modules)
    include(scripts/dependencies/brotli.cmake)
endif()
configure_file(cmake/solaris_build_config.h.in generated/solaris_build_config.h @ONLY)

function(solaris_configure_target target)
    set_target_properties(${target} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /WX)
        # clang-cl turns the CRT's "unsafe function" deprecations (fopen,
        # getenv, ...) into errors under /WX; the portable C calls are intended.
        target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
        if(CMAKE_C_COMPILER_ID STREQUAL "MSVC")
            target_compile_options(${target} PRIVATE /experimental:c11atomics)
        endif()
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Werror -Wpedantic)
        target_compile_definitions(${target} PRIVATE _POSIX_C_SOURCE=200809L)
    endif()
    if(SOLARIS_SANITIZER STREQUAL "address")
        target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(${target} PRIVATE -fsanitize=address,undefined)
    elseif(SOLARIS_SANITIZER STREQUAL "thread")
        target_compile_options(${target} PRIVATE -fsanitize=thread -fno-omit-frame-pointer)
        target_link_options(${target} PRIVATE -fsanitize=thread)
    endif()
endfunction()

add_library(solaris_core ${SOLARIS_SOURCES})
add_library(Solaris::core ALIAS solaris_core)
solaris_configure_target(solaris_core)
target_include_directories(solaris_core
    PUBLIC $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE src "${PROJECT_BINARY_DIR}/generated")
target_compile_definitions(solaris_core PRIVATE SOLARIS_BUILDING_CORE)
# Static packages other than Windows are installed as one prelinked object.
set(solaris_prelink_static OFF)
if(NOT BUILD_SHARED_LIBS AND NOT WIN32)
    set(solaris_prelink_static ON)
    include(cmake/SolarisPrelink.cmake)
    solaris_prelink_link_interface(solaris_core ${SOLARIS_PRIVATE_LIBRARIES})
else()
    target_link_libraries(solaris_core PRIVATE ${SOLARIS_PRIVATE_LIBRARIES})
endif()
# Operating-system libraries stay outside the prelinked object; a static
# package exports them as link-only requirements.
target_link_libraries(solaris_core PRIVATE ${SOLARIS_SYSTEM_LIBRARIES})
set_target_properties(solaris_core PROPERTIES
    OUTPUT_NAME solaris EXPORT_NAME core
    C_VISIBILITY_PRESET hidden POSITION_INDEPENDENT_CODE ON
    WINDOWS_EXPORT_ALL_SYMBOLS OFF)

if(BUILD_SHARED_LIBS)
    target_compile_definitions(solaris_core PUBLIC SOLARIS_SHARED)
    if(WIN32)
        target_sources(solaris_core PRIVATE "${PROJECT_BINARY_DIR}/generated/solaris.def")
        set_property(TARGET solaris_core APPEND PROPERTY LINK_DEPENDS "${PROJECT_BINARY_DIR}/generated/solaris.def")
    elseif(APPLE)
        target_link_options(solaris_core PRIVATE
            "LINKER:-exported_symbols_list,${PROJECT_BINARY_DIR}/generated/solaris.exports")
        set_property(TARGET solaris_core APPEND PROPERTY LINK_DEPENDS "${PROJECT_BINARY_DIR}/generated/solaris.exports")
    else()
        target_link_options(solaris_core PRIVATE
            "LINKER:--version-script=${PROJECT_BINARY_DIR}/generated/solaris.map")
        # Clang links the sanitizer runtime into executables only, so a
        # sanitized shared library legitimately has undefined runtime symbols.
        if(SOLARIS_SANITIZER STREQUAL "none")
            target_link_options(solaris_core PRIVATE "LINKER:--no-undefined")
        endif()
        set_property(TARGET solaris_core APPEND PROPERTY LINK_DEPENDS "${PROJECT_BINARY_DIR}/generated/solaris.map")
    endif()
    if(ANDROID)
        target_link_options(solaris_core PRIVATE "LINKER:-z,max-page-size=16384")
    endif()
endif()
if(NOT SOLARIS_SANITIZER STREQUAL "none")
    if(SOLARIS_SANITIZER STREQUAL "address")
        target_link_options(solaris_core INTERFACE -fsanitize=address,undefined)
    else()
        target_link_options(solaris_core INTERFACE -fsanitize=thread)
    endif()
endif()

if(SOLARIS_BUILD_BENCHMARKS AND (CMAKE_SYSTEM_NAME STREQUAL "Darwin" OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
   AND NOT CMAKE_CROSSCOMPILING)
    add_subdirectory(tests/bench)
endif()

if(SOLARIS_BUILD_EXAMPLES)
    add_executable(solaris_minimal_host examples/minimal_host.c)
    solaris_configure_target(solaris_minimal_host)
    target_link_libraries(solaris_minimal_host PRIVATE Solaris::core)
    add_executable(solaris_config_host examples/config_host.c)
    solaris_configure_target(solaris_config_host)
    target_link_libraries(solaris_config_host PRIVATE Solaris::core)
endif()

if(SOLARIS_BUILD_TESTS AND BUILD_TESTING AND NOT CMAKE_CROSSCOMPILING)
    find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
    add_executable(solaris_sdk_smoke tests/sdk/smoke.c)
    solaris_configure_target(solaris_sdk_smoke)
    target_include_directories(solaris_sdk_smoke PRIVATE "${PROJECT_BINARY_DIR}/generated")
    target_link_libraries(solaris_sdk_smoke PRIVATE Solaris::core)
    add_test(NAME sdk_smoke COMMAND solaris_sdk_smoke)
    add_executable(solaris_config_sdk_tests tests/sdk/config.c)
    solaris_configure_target(solaris_config_sdk_tests)
    target_include_directories(solaris_config_sdk_tests PRIVATE "${PROJECT_BINARY_DIR}/generated")
    target_link_libraries(solaris_config_sdk_tests PRIVATE Solaris::core)
    add_test(NAME config_sdk_contract COMMAND solaris_config_sdk_tests)
    set_tests_properties(config_sdk_contract PROPERTIES TIMEOUT 30)

    # Internal services are tested without adding test hooks to the shared ABI.
    add_library(solaris_test_core STATIC ${SOLARIS_SOURCES})
    solaris_configure_target(solaris_test_core)
    target_include_directories(solaris_test_core PUBLIC include PRIVATE src "${PROJECT_BINARY_DIR}/generated")
    target_link_libraries(solaris_test_core PUBLIC ${SOLARIS_PRIVATE_LIBRARIES} ${SOLARIS_SYSTEM_LIBRARIES})
    add_executable(solaris_lifecycle_tests tests/contracts/runtime/lifecycle.c)
    solaris_configure_target(solaris_lifecycle_tests)
    target_include_directories(solaris_lifecycle_tests PRIVATE src)
    target_link_libraries(solaris_lifecycle_tests PRIVATE solaris_test_core)
    add_test(NAME lifecycle_contract COMMAND solaris_lifecycle_tests)
    set_tests_properties(sdk_smoke lifecycle_contract PROPERTIES TIMEOUT 30)
    add_executable(solaris_platform_sdk_tests tests/sdk/platform.c)
    solaris_configure_target(solaris_platform_sdk_tests)
    target_include_directories(solaris_platform_sdk_tests PRIVATE "${PROJECT_BINARY_DIR}/generated")
    target_link_libraries(solaris_platform_sdk_tests PRIVATE Solaris::core)
    add_test(NAME platform_sdk_contract COMMAND solaris_platform_sdk_tests)
    set_tests_properties(platform_sdk_contract PROPERTIES TIMEOUT 30 LABELS "m3;M3-C02;M3-L02;M3-B01")
    add_executable(solaris_memory_alignment_tests tests/contracts/runtime/alignment.c)
    solaris_configure_target(solaris_memory_alignment_tests)
    target_include_directories(solaris_memory_alignment_tests PRIVATE src)
    target_link_libraries(solaris_memory_alignment_tests PRIVATE solaris_test_core)
    add_test(NAME memory_alignment_contract COMMAND solaris_memory_alignment_tests)
    set_tests_properties(memory_alignment_contract PROPERTIES TIMEOUT 30)
    add_executable(solaris_executor_tests tests/contracts/runtime/executor.c)
    solaris_configure_target(solaris_executor_tests)
    target_include_directories(solaris_executor_tests PRIVATE src tests)
    target_link_libraries(solaris_executor_tests PRIVATE solaris_test_core)
    add_test(NAME executor_contract COMMAND solaris_executor_tests)
    set_tests_properties(executor_contract PROPERTIES TIMEOUT 30)
    add_executable(solaris_m2_foundation_tests tests/contracts/runtime/m2_foundation.c)
    solaris_configure_target(solaris_m2_foundation_tests)
    target_include_directories(solaris_m2_foundation_tests PRIVATE src tests)
    target_link_libraries(solaris_m2_foundation_tests PRIVATE solaris_test_core)
    add_test(NAME m2_foundation_contract COMMAND solaris_m2_foundation_tests)
    set_tests_properties(m2_foundation_contract PROPERTIES TIMEOUT 30)
    add_executable(solaris_config_slots_tests tests/contracts/runtime/config_slots.c)
    solaris_configure_target(solaris_config_slots_tests)
    target_include_directories(solaris_config_slots_tests PRIVATE src tests)
    target_link_libraries(solaris_config_slots_tests PRIVATE solaris_test_core)
    add_test(NAME config_slots_contract COMMAND solaris_config_slots_tests)
    set_tests_properties(config_slots_contract PROPERTIES TIMEOUT 30)
    add_executable(solaris_engine_hooks_tests tests/contracts/runtime/engine_hooks.c)
    solaris_configure_target(solaris_engine_hooks_tests)
    target_include_directories(solaris_engine_hooks_tests PRIVATE src tests)
    target_link_libraries(solaris_engine_hooks_tests PRIVATE solaris_test_core)
    add_test(NAME engine_hooks_contract COMMAND solaris_engine_hooks_tests)
    set_tests_properties(engine_hooks_contract PROPERTIES TIMEOUT 30)
    if("proxy_inbound" IN_LIST solaris_enabled_modules OR "dns_listener" IN_LIST solaris_enabled_modules)
        add_executable(solaris_runtime_proxy_tests tests/sdk/runtime_proxy.c)
        solaris_configure_target(solaris_runtime_proxy_tests)
        target_link_libraries(solaris_runtime_proxy_tests PRIVATE Solaris::core)
    endif()
    if(SOLARIS_ENABLE_PROXY_INBOUND)
        foreach(outbound IN ITEMS DIRECT REJECT)
            if((outbound STREQUAL "DIRECT" AND SOLARIS_ENABLE_DIRECT AND NOT SOLARIS_ENABLE_BLOCK) OR
               (outbound STREQUAL "REJECT" AND SOLARIS_ENABLE_BLOCK AND NOT SOLARIS_ENABLE_DIRECT))
                string(TOLOWER "${outbound}" test_target)
                add_test(NAME builtin_${test_target}_contract COMMAND "${Python3_EXECUTABLE}"
                    "${PROJECT_SOURCE_DIR}/tests/support/config/builtin_trim.py"
                    "$<TARGET_FILE:solaris_runtime_proxy_tests>" ${outbound})
                set_tests_properties(builtin_${test_target}_contract PROPERTIES TIMEOUT 30)
            endif()
        endforeach()
    endif()
    if(SOLARIS_ENABLE_DIRECT)
        if("dns_udp" IN_LIST solaris_enabled_modules AND "dns_tcp" IN_LIST solaris_enabled_modules)
            if("dns_listener" IN_LIST solaris_enabled_modules)
                add_test(NAME dns_listener_contract COMMAND "${Python3_EXECUTABLE}"
                    "${PROJECT_SOURCE_DIR}/tests/support/config/dns_listener.py" "$<TARGET_FILE:solaris_runtime_proxy_tests>")
                set_tests_properties(dns_listener_contract PROPERTIES TIMEOUT 120 LABELS "m3;M3-D01;M3-D02;M3-L03")
            endif()
            add_executable(solaris_config_dns_tests tests/contracts/config/dns.c)
            solaris_configure_target(solaris_config_dns_tests)
            target_include_directories(solaris_config_dns_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
            target_link_libraries(solaris_config_dns_tests PRIVATE solaris_test_core)
            add_test(NAME config_dns_contract COMMAND solaris_config_dns_tests)
            set_tests_properties(config_dns_contract PROPERTIES TIMEOUT 60 LABELS "m3;M3-C01;M3-C02")
        endif()
        add_executable(solaris_config_bounds_tests tests/contracts/config/bounds.c)
        solaris_configure_target(solaris_config_bounds_tests)
        target_link_libraries(solaris_config_bounds_tests PRIVATE Solaris::core)
        add_test(NAME config_bounds_contract COMMAND solaris_config_bounds_tests)
        set_tests_properties(config_bounds_contract PROPERTIES TIMEOUT 30)
        if(SOLARIS_ENABLE_BLOCK AND "group_select" IN_LIST solaris_enabled_modules)
            add_executable(solaris_config_control_tests tests/contracts/runtime/config_control.c)
            solaris_configure_target(solaris_config_control_tests)
            target_include_directories(solaris_config_control_tests PRIVATE src tests)
            target_link_libraries(solaris_config_control_tests PRIVATE solaris_test_core)
            add_test(NAME config_control_contract COMMAND solaris_config_control_tests)
            set_tests_properties(config_control_contract PROPERTIES TIMEOUT 60)
        endif()
        add_executable(solaris_config_modules_tests tests/contracts/runtime/config_modules.c)
        solaris_configure_target(solaris_config_modules_tests)
        target_include_directories(solaris_config_modules_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
        target_link_libraries(solaris_config_modules_tests PRIVATE solaris_test_core)
        add_test(NAME config_modules_contract COMMAND solaris_config_modules_tests)
        set_tests_properties(config_modules_contract PROPERTIES TIMEOUT 30)
        if(UNIX AND "proxy_chain" IN_LIST solaris_enabled_modules AND SOLARIS_ENABLE_SOCKS5 AND
           "group_select" IN_LIST solaris_enabled_modules)
            add_executable(solaris_chain_runtime_tests tests/contracts/runtime/chain.c)
            solaris_configure_target(solaris_chain_runtime_tests)
            target_include_directories(solaris_chain_runtime_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
            target_link_libraries(solaris_chain_runtime_tests PRIVATE solaris_test_core)
            add_test(NAME chain_runtime_contract COMMAND solaris_chain_runtime_tests)
            set_tests_properties(chain_runtime_contract PROPERTIES TIMEOUT 30 LABELS "M6-02")
        endif()
    endif()
    set(m3_cases stream_bridge socket_preparation socket_policy_io tcp_batch tcp_close_cause)
    if("dns_service" IN_LIST solaris_enabled_modules)
        list(APPEND m3_cases dns_lookup dns_wire dns_cache hosts_snapshot fakeip_pool)
    endif()
    foreach(m3_case IN LISTS m3_cases)
        if(m3_case STREQUAL "stream_bridge" AND NOT "stream_bridge" IN_LIST solaris_enabled_modules)
            continue()
        endif()
        if(m3_case STREQUAL "dns_lookup")
            set(m3_source tests/contracts/dns/lookup.c)
        elseif(m3_case STREQUAL "dns_wire")
            set(m3_source tests/contracts/dns/wire.c)
        elseif(m3_case STREQUAL "dns_cache")
            set(m3_source tests/contracts/dns/cache.c)
        elseif(m3_case STREQUAL "socket_preparation")
            set(m3_source tests/contracts/transport/socket_preparation.c)
        elseif(m3_case STREQUAL "socket_policy_io")
            set(m3_source tests/contracts/transport/socket_policy_io.c)
        elseif(m3_case STREQUAL "tcp_batch")
            set(m3_source tests/contracts/transport/tcp_batch.c)
        elseif(m3_case STREQUAL "tcp_close_cause")
            set(m3_source tests/contracts/transport/tcp_close_cause.c)
        elseif(m3_case STREQUAL "hosts_snapshot")
            set(m3_source tests/contracts/dns/hosts.c)
        elseif(m3_case STREQUAL "fakeip_pool")
            set(m3_source tests/contracts/dns/fakeip.c)
        else()
            set(m3_source tests/contracts/transport/bridge.c)
        endif()
        add_executable(solaris_${m3_case}_tests ${m3_source})
        solaris_configure_target(solaris_${m3_case}_tests)
        target_include_directories(solaris_${m3_case}_tests PRIVATE src tests)
        target_link_libraries(solaris_${m3_case}_tests PRIVATE solaris_test_core)
        add_test(NAME ${m3_case}_contract COMMAND solaris_${m3_case}_tests)
        set_tests_properties(${m3_case}_contract PROPERTIES TIMEOUT 60 LABELS "m3")
    endforeach()
    if("dns_exchange" IN_LIST solaris_enabled_modules)
        add_executable(solaris_dns_exchange_tests tests/contracts/dns/exchange.c)
        solaris_configure_target(solaris_dns_exchange_tests)
        target_include_directories(solaris_dns_exchange_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
        target_link_libraries(solaris_dns_exchange_tests PRIVATE solaris_test_core)
        add_test(NAME dns_exchange_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/dns/exchange.py" "$<TARGET_FILE:solaris_dns_exchange_tests>")
        set_tests_properties(dns_exchange_contract PROPERTIES TIMEOUT 120 LABELS "m3;M3-D02;M3-D06;M3-L03")
    endif()
    set_property(TEST socket_preparation_contract socket_policy_io_contract APPEND PROPERTY LABELS "M3-D06;M3-L02;M3-L03")
    # Both contracts resolve through plaintext UDP and TCP upstreams, so they
    # exist only when those two transport modules are built.
    if("dns_udp" IN_LIST solaris_enabled_modules AND "dns_tcp" IN_LIST solaris_enabled_modules)
        add_executable(solaris_dns_policy_tests tests/contracts/dns/policy.c)
        solaris_configure_target(solaris_dns_policy_tests)
        target_include_directories(solaris_dns_policy_tests PRIVATE src tests)
        target_link_libraries(solaris_dns_policy_tests PRIVATE solaris_test_core)
        add_test(NAME dns_policy_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/dns/policy.py" "$<TARGET_FILE:solaris_dns_policy_tests>")
        set_tests_properties(dns_policy_contract PROPERTIES TIMEOUT 90 LABELS "m3;M3-D04;M3-D03")
        add_executable(solaris_dns_service_tests tests/contracts/dns/service.c)
        solaris_configure_target(solaris_dns_service_tests)
        target_include_directories(solaris_dns_service_tests PRIVATE src tests)
        target_link_libraries(solaris_dns_service_tests PRIVATE solaris_test_core)
        add_test(NAME dns_service_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/dns/service.py" "$<TARGET_FILE:solaris_dns_service_tests>")
        set_tests_properties(dns_service_contract PROPERTIES TIMEOUT 120
            LABELS "m3;M3-D03;M3-D04;M3-D06;M3-L02;M3-L03")
    endif()
    # System servers from the snapshots are plain UDP; the fixture uses direct mode.
    if("dns_udp" IN_LIST solaris_enabled_modules AND SOLARIS_ENABLE_DIRECT)
        add_executable(solaris_config_dns_network_tests tests/contracts/runtime/config_dns_network.c)
        solaris_configure_target(solaris_config_dns_network_tests)
        target_include_directories(solaris_config_dns_network_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
        target_link_libraries(solaris_config_dns_network_tests PRIVATE solaris_test_core)
        add_test(NAME config_dns_network_contract COMMAND solaris_config_dns_network_tests)
        set_tests_properties(config_dns_network_contract PROPERTIES TIMEOUT 30 LABELS "m3;M3-L02;M3-D06")
    endif()
    if("dns_service" IN_LIST solaris_enabled_modules)
        set_property(TEST hosts_snapshot_contract APPEND PROPERTY LABELS "M3-D04;M3-C02")
        set_property(TEST dns_wire_contract APPEND PROPERTY LABELS "M3-D01;M3-C02")
        set_property(TEST dns_lookup_contract APPEND PROPERTY LABELS "M3-D06;M3-L02")
        set_property(TEST dns_cache_contract APPEND PROPERTY LABELS "M3-D03;M3-C02")
        set_property(TEST fakeip_pool_contract APPEND PROPERTY LABELS "M3-F01;M3-F03;M3-F04;M3-C02")
    endif()
    if(SOLARIS_ENABLE_DIRECT AND "dns_listener" IN_LIST solaris_enabled_modules AND
       "dns_udp" IN_LIST solaris_enabled_modules)
        add_executable(solaris_fakeip_checkpoint_sdk_tests tests/sdk/fakeip_checkpoint.c)
        solaris_configure_target(solaris_fakeip_checkpoint_sdk_tests)
        target_link_libraries(solaris_fakeip_checkpoint_sdk_tests PRIVATE Solaris::core)
        if(WIN32)
            target_link_libraries(solaris_fakeip_checkpoint_sdk_tests PRIVATE ws2_32)
        endif()
        add_test(NAME fakeip_checkpoint_sdk_contract COMMAND solaris_fakeip_checkpoint_sdk_tests)
        set_tests_properties(fakeip_checkpoint_sdk_contract PROPERTIES TIMEOUT 35 LABELS "m3;M3-F04")
        add_executable(solaris_fakeip_persist_sdk_tests tests/sdk/fakeip_persist.c)
        solaris_configure_target(solaris_fakeip_persist_sdk_tests)
        target_link_libraries(solaris_fakeip_persist_sdk_tests PRIVATE Solaris::core)
        if(WIN32)
            target_link_libraries(solaris_fakeip_persist_sdk_tests PRIVATE ws2_32)
        endif()
        add_test(NAME fakeip_persist_sdk_contract COMMAND solaris_fakeip_persist_sdk_tests)
        set_tests_properties(fakeip_persist_sdk_contract PROPERTIES TIMEOUT 60 LABELS "m3;M3-F04")
        if("proxy_inbound" IN_LIST solaris_enabled_modules)
            add_executable(solaris_memory_trim_sdk_tests tests/sdk/memory_trim.c)
            solaris_configure_target(solaris_memory_trim_sdk_tests)
            target_link_libraries(solaris_memory_trim_sdk_tests PRIVATE Solaris::core)
            if(WIN32)
                target_link_libraries(solaris_memory_trim_sdk_tests PRIVATE ws2_32)
            endif()
            add_test(NAME memory_trim_sdk_contract COMMAND solaris_memory_trim_sdk_tests)
            set_tests_properties(memory_trim_sdk_contract PROPERTIES TIMEOUT 60 LABELS "m3")
        endif()
    endif()
    if(TEST stream_bridge_contract)
        set_property(TEST stream_bridge_contract APPEND PROPERTY LABELS "M3-T02;M3-L03;M3-C02")
    endif()
    if("dns_dot" IN_LIST solaris_enabled_modules)
        include(cmake/SolarisDnsDotTests.cmake)
    endif()
    if("dns_doh" IN_LIST solaris_enabled_modules)
        include(cmake/SolarisDnsDohTests.cmake)
    endif()
    if("http2" IN_LIST solaris_enabled_modules)
        include(cmake/SolarisHttp2Tests.cmake)
    endif()
    if("sniff_stage" IN_LIST solaris_enabled_modules)
        add_executable(solaris_sniff_tests tests/contracts/policy/sniff.c)
        solaris_configure_target(solaris_sniff_tests)
        target_include_directories(solaris_sniff_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
        target_link_libraries(solaris_sniff_tests PRIVATE solaris_test_core)
        add_test(NAME sniff_parser_contract COMMAND solaris_sniff_tests
            "${PROJECT_SOURCE_DIR}/tests/support/inbound/tun/quic_vectors")
        set_tests_properties(sniff_parser_contract PROPERTIES TIMEOUT 30 LABELS "m3;M3-T04")
    endif()
    add_executable(solaris_route_tests tests/contracts/policy/route.c)
    solaris_configure_target(solaris_route_tests)
    target_include_directories(solaris_route_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
    target_link_libraries(solaris_route_tests PRIVATE solaris_test_core)
    add_test(NAME route_contract COMMAND solaris_route_tests)
    set_tests_properties(route_contract PROPERTIES TIMEOUT 30 LABELS "m3;M3-F01;M3-F03;M3-L03")
    if("direct" IN_LIST solaris_enabled_modules)
        add_executable(solaris_group_modules_tests tests/contracts/policy/groups.c)
        solaris_configure_target(solaris_group_modules_tests)
        target_include_directories(solaris_group_modules_tests PRIVATE src "${PROJECT_BINARY_DIR}/generated")
        target_link_libraries(solaris_group_modules_tests PRIVATE solaris_test_core)
        add_test(NAME group_modules_contract COMMAND solaris_group_modules_tests)
        set_tests_properties(group_modules_contract PROPERTIES TIMEOUT 30 LABELS "m4;M4-02")
        if("group_select" IN_LIST solaris_enabled_modules AND "group_url_test" IN_LIST solaris_enabled_modules AND
           "group_fallback" IN_LIST solaris_enabled_modules AND "group_load_balance" IN_LIST solaris_enabled_modules)
            add_executable(solaris_group_health_tests tests/contracts/runtime/group_health.c)
            solaris_configure_target(solaris_group_health_tests)
            target_include_directories(solaris_group_health_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
            target_link_libraries(solaris_group_health_tests PRIVATE solaris_test_core)
            add_test(NAME group_health_contract COMMAND solaris_group_health_tests)
            set_tests_properties(group_health_contract PROPERTIES TIMEOUT 30 LABELS "m4;M4-02")
        endif()
    endif()
    add_executable(solaris_rule_modules_tests tests/contracts/policy/rules.c)
    solaris_configure_target(solaris_rule_modules_tests)
    target_include_directories(solaris_rule_modules_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
    target_link_libraries(solaris_rule_modules_tests PRIVATE solaris_test_core)
    add_test(NAME rule_modules_contract COMMAND solaris_rule_modules_tests)
    set_tests_properties(rule_modules_contract PROPERTIES TIMEOUT 60)
    if("rule_domain" IN_LIST solaris_enabled_modules AND "rule_cidr" IN_LIST solaris_enabled_modules AND
       "rule_port" IN_LIST solaris_enabled_modules AND "rule_network" IN_LIST solaris_enabled_modules AND
       "rule_set" IN_LIST solaris_enabled_modules)
        add_executable(solaris_route_differential_tests tests/contracts/policy/differential.c
            tests/support/policy/naive.c)
        solaris_configure_target(solaris_route_differential_tests)
        target_include_directories(solaris_route_differential_tests PRIVATE src tests)
        target_link_libraries(solaris_route_differential_tests PRIVATE solaris_test_core)
        add_test(NAME route_differential_contract COMMAND solaris_route_differential_tests)
        set_tests_properties(route_differential_contract PROPERTIES TIMEOUT 120)
    endif()
    if("rule_domain" IN_LIST solaris_enabled_modules AND "rule_cidr" IN_LIST solaris_enabled_modules)
        add_executable(solaris_route_bench EXCLUDE_FROM_ALL tests/bench/route_bench.c)
        solaris_configure_target(solaris_route_bench)
        target_include_directories(solaris_route_bench PRIVATE src tests)
        target_link_libraries(solaris_route_bench PRIVATE solaris_test_core)
    endif()
    add_executable(solaris_operation_tests tests/contracts/runtime/operations.c)
    solaris_configure_target(solaris_operation_tests)
    target_include_directories(solaris_operation_tests PRIVATE src tests)
    target_link_libraries(solaris_operation_tests PRIVATE solaris_test_core)
    add_test(NAME operation_contract COMMAND solaris_operation_tests)
    set_tests_properties(operation_contract PROPERTIES TIMEOUT 30)
    if("direct" IN_LIST solaris_enabled_modules AND "block" IN_LIST solaris_enabled_modules AND
       "socks5" IN_LIST solaris_enabled_modules AND "group_select" IN_LIST solaris_enabled_modules)
        if("rule_domain" IN_LIST solaris_enabled_modules AND "rule_cidr" IN_LIST solaris_enabled_modules)
            add_executable(solaris_config_compile_tests tests/contracts/config/compile.c)
            solaris_configure_target(solaris_config_compile_tests)
            target_include_directories(solaris_config_compile_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
            target_link_libraries(solaris_config_compile_tests PRIVATE solaris_test_core)
            add_test(NAME config_compile_contract COMMAND solaris_config_compile_tests
                "${PROJECT_SOURCE_DIR}/tests/support/config/valid.conf")
            set_tests_properties(config_compile_contract PROPERTIES TIMEOUT 30)
        endif()
        # Built with and without proxy_chain: the pruned build checks the refusal.
        add_executable(solaris_config_chain_tests tests/contracts/config/chain.c)
        solaris_configure_target(solaris_config_chain_tests)
        target_include_directories(solaris_config_chain_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
        target_link_libraries(solaris_config_chain_tests PRIVATE solaris_test_core)
        add_test(NAME config_chain_contract COMMAND solaris_config_chain_tests)
        set_tests_properties(config_chain_contract PROPERTIES TIMEOUT 30 LABELS "M6-02")
        if("rule_domain" IN_LIST solaris_enabled_modules AND "rule_cidr" IN_LIST solaris_enabled_modules AND
           "rule_port" IN_LIST solaris_enabled_modules AND "rule_network" IN_LIST solaris_enabled_modules)
            add_executable(solaris_config_dump_tests tests/contracts/config/dump.c)
            solaris_configure_target(solaris_config_dump_tests)
            target_include_directories(solaris_config_dump_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
            target_link_libraries(solaris_config_dump_tests PRIVATE solaris_test_core)
            add_test(NAME config_native_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/config/native.py" "$<TARGET_FILE:solaris_config_dump_tests>"
                --report "${PROJECT_BINARY_DIR}/config-native.json")
            set_tests_properties(config_native_contract PROPERTIES TIMEOUT 60 LABELS "cfg;CFG-01;CFG-02")
        endif()
        if("rule_domain" IN_LIST solaris_enabled_modules AND "rule_cidr" IN_LIST solaris_enabled_modules AND
           "rule_network" IN_LIST solaris_enabled_modules)
            add_executable(solaris_config_routing_tests tests/contracts/config/routing.c)
            solaris_configure_target(solaris_config_routing_tests)
            target_include_directories(solaris_config_routing_tests PRIVATE src tests)
            target_link_libraries(solaris_config_routing_tests PRIVATE solaris_test_core)
            add_test(NAME config_routing_contract COMMAND solaris_config_routing_tests)
            set_tests_properties(config_routing_contract PROPERTIES TIMEOUT 30)
        endif()
    endif()
    add_executable(solaris_module_tests tests/contracts/module/registry.c)
    solaris_configure_target(solaris_module_tests)
    target_include_directories(solaris_module_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
    target_link_libraries(solaris_module_tests PRIVATE solaris_test_core)
    add_test(NAME module_contract COMMAND solaris_module_tests)
    set_tests_properties(module_contract PROPERTIES TIMEOUT 30)
    add_executable(solaris_udp_lifecycle_tests tests/contracts/flow/udp/lifecycle.c)
    solaris_configure_target(solaris_udp_lifecycle_tests)
    target_include_directories(solaris_udp_lifecycle_tests PRIVATE src tests)
    target_link_libraries(solaris_udp_lifecycle_tests PRIVATE solaris_test_core)
    add_test(NAME udp_lifecycle_contract COMMAND solaris_udp_lifecycle_tests)
    set_tests_properties(udp_lifecycle_contract PROPERTIES TIMEOUT 30)
    if("uot" IN_LIST solaris_enabled_modules OR "xudp" IN_LIST solaris_enabled_modules)
        add_executable(solaris_datagram_stream_tests tests/contracts/transport/datagram_stream.c)
        solaris_configure_target(solaris_datagram_stream_tests)
        target_include_directories(solaris_datagram_stream_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
        target_link_libraries(solaris_datagram_stream_tests PRIVATE solaris_test_core)
    endif()
    foreach(codec IN ITEMS uot xudp)
        if(codec IN_LIST solaris_enabled_modules)
            add_executable(solaris_${codec}_codec_tests tests/contracts/transport/${codec}_codec.c)
            solaris_configure_target(solaris_${codec}_codec_tests)
            target_include_directories(solaris_${codec}_codec_tests PRIVATE src tests)
            target_link_libraries(solaris_${codec}_codec_tests PRIVATE solaris_test_core)
            set(peer "${PROJECT_SOURCE_DIR}/tests/support/transport/${codec}_codec.py")
            add_test(NAME ${codec}_codec_contract COMMAND "${Python3_EXECUTABLE}"
                "${peer}" "$<TARGET_FILE:solaris_${codec}_codec_tests>")
            if(codec STREQUAL "uot")
                set(stream_test datagram_stream_contract)
                set(stream_args)
            else()
                set(stream_test xudp_stream_contract)
                set(stream_args xudp)
            endif()
            add_test(NAME ${stream_test} COMMAND "${Python3_EXECUTABLE}"
                "${peer}" "$<TARGET_FILE:solaris_datagram_stream_tests>" ${stream_args})
            set_tests_properties(${codec}_codec_contract ${stream_test} PROPERTIES TIMEOUT 30)
        endif()
    endforeach()
    if("stream_filter" IN_LIST solaris_enabled_modules)
        add_executable(solaris_stream_filter_tests tests/contracts/transport/stream_filter.c)
        solaris_configure_target(solaris_stream_filter_tests)
        target_include_directories(solaris_stream_filter_tests PRIVATE src tests)
        target_link_libraries(solaris_stream_filter_tests PRIVATE solaris_test_core)
        add_test(NAME stream_filter_contract COMMAND solaris_stream_filter_tests)
        set_tests_properties(stream_filter_contract PROPERTIES TIMEOUT 30)
    endif()
    add_executable(solaris_observation_tests tests/contracts/flow/observation.c)
    solaris_configure_target(solaris_observation_tests)
    target_include_directories(solaris_observation_tests PRIVATE src tests)
    target_link_libraries(solaris_observation_tests PRIVATE solaris_test_core)
    add_test(NAME observation_contract COMMAND solaris_observation_tests)
    set_tests_properties(observation_contract PROPERTIES TIMEOUT 30)
    add_executable(solaris_observation_admission_tests tests/contracts/flow/observation_admission.c)
    solaris_configure_target(solaris_observation_admission_tests)
    target_include_directories(solaris_observation_admission_tests PRIVATE src tests)
    target_link_libraries(solaris_observation_admission_tests PRIVATE solaris_test_core)
    add_test(NAME observation_admission_contract COMMAND solaris_observation_admission_tests)
    set_tests_properties(observation_admission_contract PROPERTIES TIMEOUT 30)
    if("http_probe" IN_LIST solaris_enabled_modules)
        add_executable(solaris_probe_tests tests/contracts/flow/probe.c)
        solaris_configure_target(solaris_probe_tests)
        target_include_directories(solaris_probe_tests PRIVATE src tests)
        target_link_libraries(solaris_probe_tests PRIVATE solaris_test_core)
        add_test(NAME probe_contract COMMAND solaris_probe_tests)
        set_tests_properties(probe_contract PROPERTIES TIMEOUT 30)
    endif()
    add_executable(solaris_log_tests tests/contracts/observe/log.c)
    solaris_configure_target(solaris_log_tests)
    target_include_directories(solaris_log_tests PRIVATE src tests)
    target_link_libraries(solaris_log_tests PRIVATE solaris_test_core)
    add_test(NAME log_contract COMMAND solaris_log_tests)
    set_tests_properties(log_contract PROPERTIES TIMEOUT 30)
    add_executable(solaris_sdk_observe_tests tests/contracts/runtime/observe.c)
    solaris_configure_target(solaris_sdk_observe_tests)
    target_include_directories(solaris_sdk_observe_tests PRIVATE src tests)
    target_link_libraries(solaris_sdk_observe_tests PRIVATE solaris_test_core)
    add_test(NAME sdk_observe_contract COMMAND solaris_sdk_observe_tests)
    set_tests_properties(sdk_observe_contract PROPERTIES TIMEOUT 30)
    if(SOLARIS_ENABLE_DIRECT AND SOLARIS_ENABLE_BLOCK AND "probe" IN_LIST solaris_enabled_modules)
        add_executable(solaris_sdk_probe_tests tests/contracts/flow/sdk_probe.c)
        solaris_configure_target(solaris_sdk_probe_tests)
        target_include_directories(solaris_sdk_probe_tests PRIVATE src tests)
        target_link_libraries(solaris_sdk_probe_tests PRIVATE solaris_test_core)
        add_test(NAME sdk_probe_contract COMMAND solaris_sdk_probe_tests)
        set_tests_properties(sdk_probe_contract PROPERTIES TIMEOUT 60)
        if("tls" IN_LIST solaris_enabled_modules)
            add_test(NAME sdk_probe_https_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/flow/sdk_probe_https.py" "$<TARGET_FILE:solaris_sdk_probe_tests>")
            set_tests_properties(sdk_probe_https_contract PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)
        endif()
    endif()
    if("session" IN_LIST solaris_enabled_modules)
        add_executable(solaris_session_tests tests/contracts/transport/session.c)
        solaris_configure_target(solaris_session_tests)
        target_include_directories(solaris_session_tests PRIVATE src tests)
        target_link_libraries(solaris_session_tests PRIVATE solaris_test_core)
        add_test(NAME session_contract COMMAND solaris_session_tests)
        set_tests_properties(session_contract PROPERTIES TIMEOUT 30)
    endif()
    add_executable(solaris_tcp_relay_tests tests/contracts/flow/tcp.c)
    solaris_configure_target(solaris_tcp_relay_tests)
    target_include_directories(solaris_tcp_relay_tests PRIVATE src tests)
    target_link_libraries(solaris_tcp_relay_tests PRIVATE solaris_test_core)
    add_test(NAME tcp_relay_contract COMMAND solaris_tcp_relay_tests)
    set_tests_properties(tcp_relay_contract PROPERTIES TIMEOUT 30)
    if(SOLARIS_ENABLE_PROXY_INBOUND)
        add_executable(solaris_http_proxy_codec_tests tests/contracts/inbound/proxy/http.c)
        solaris_configure_target(solaris_http_proxy_codec_tests)
        target_include_directories(solaris_http_proxy_codec_tests PRIVATE src tests)
        target_link_libraries(solaris_http_proxy_codec_tests PRIVATE solaris_test_core)
        add_test(NAME http_proxy_codec_contract COMMAND solaris_http_proxy_codec_tests)
        set_tests_properties(http_proxy_codec_contract PROPERTIES TIMEOUT 30)
        if(SOLARIS_ENABLE_DIRECT)
            add_executable(solaris_config_transactions_tests tests/contracts/runtime/config_transactions.c)
            solaris_configure_target(solaris_config_transactions_tests)
            target_include_directories(solaris_config_transactions_tests PRIVATE src tests)
            target_link_libraries(solaris_config_transactions_tests PRIVATE solaris_test_core)
            add_test(NAME config_transactions_contract COMMAND solaris_config_transactions_tests)
            set_tests_properties(config_transactions_contract PROPERTIES TIMEOUT 90)
            if("socks5" IN_LIST solaris_enabled_modules AND "rule_port" IN_LIST solaris_enabled_modules AND
               "group_url_test" IN_LIST solaris_enabled_modules AND "group_fallback" IN_LIST solaris_enabled_modules AND
               "group_load_balance" IN_LIST solaris_enabled_modules)
                add_test(NAME group_acceptance_contract COMMAND "${Python3_EXECUTABLE}"
                    "${PROJECT_SOURCE_DIR}/tests/support/config/group_acceptance.py" "$<TARGET_FILE:solaris_runtime_proxy_tests>")
                set_tests_properties(group_acceptance_contract PROPERTIES TIMEOUT 45 LABELS "m4;M4-02")
            endif()
            if(SOLARIS_ENABLE_BLOCK)
                if("rule_cidr" IN_LIST solaris_enabled_modules)
                    add_executable(solaris_routed_inbound_tests tests/contracts/inbound/routed.c)
                    solaris_configure_target(solaris_routed_inbound_tests)
                    target_include_directories(solaris_routed_inbound_tests PRIVATE src tests)
                    target_link_libraries(solaris_routed_inbound_tests PRIVATE solaris_test_core)
                    add_test(NAME routed_inbound_contract COMMAND "${Python3_EXECUTABLE}"
                        "${PROJECT_SOURCE_DIR}/tests/support/inbound/routed.py" "$<TARGET_FILE:solaris_routed_inbound_tests>")
                    set_tests_properties(routed_inbound_contract PROPERTIES TIMEOUT 90)
                    add_test(NAME runtime_proxy_contract COMMAND "${Python3_EXECUTABLE}"
                        "${PROJECT_SOURCE_DIR}/tests/support/config/runtime_proxy.py" "$<TARGET_FILE:solaris_runtime_proxy_tests>")
                    set_tests_properties(runtime_proxy_contract PROPERTIES TIMEOUT 90)
                endif()
                if("group_select" IN_LIST solaris_enabled_modules AND "probe" IN_LIST solaris_enabled_modules)
                    add_test(NAME runtime_control_contract COMMAND "${Python3_EXECUTABLE}"
                        "${PROJECT_SOURCE_DIR}/tests/support/config/runtime_control.py" "$<TARGET_FILE:solaris_runtime_proxy_tests>")
                    set_tests_properties(runtime_control_contract PROPERTIES TIMEOUT 120)
                endif()
                if("rule_domain" IN_LIST solaris_enabled_modules AND "rule_port" IN_LIST solaris_enabled_modules AND
                   "rule_network" IN_LIST solaris_enabled_modules)
                    set(solaris_acceptance_args)
                    if(NOT SOLARIS_ENABLE_SOCKS5)
                        list(APPEND solaris_acceptance_args --without-socks)
                    endif()
                    add_test(NAME runtime_acceptance_contract COMMAND "${Python3_EXECUTABLE}"
                        "${PROJECT_SOURCE_DIR}/tests/support/config/runtime_acceptance.py"
                        "$<TARGET_FILE:solaris_runtime_proxy_tests>" ${solaris_acceptance_args})
                    set_tests_properties(runtime_acceptance_contract PROPERTIES TIMEOUT 120)
                endif()
                if("rule_domain" IN_LIST solaris_enabled_modules AND "rule_cidr" IN_LIST solaris_enabled_modules)
                    add_executable(solaris_route_acceptance_tests tests/contracts/runtime/route_acceptance.c)
                    solaris_configure_target(solaris_route_acceptance_tests)
                    target_include_directories(solaris_route_acceptance_tests PRIVATE src tests)
                    target_link_libraries(solaris_route_acceptance_tests PRIVATE solaris_test_core)
                    add_test(NAME route_acceptance_contract COMMAND "${Python3_EXECUTABLE}"
                        "${PROJECT_SOURCE_DIR}/tests/support/config/route_acceptance.py"
                        "$<TARGET_FILE:solaris_route_acceptance_tests>")
                    set_tests_properties(route_acceptance_contract PROPERTIES TIMEOUT 180)
                endif()
                if("rule_set" IN_LIST solaris_enabled_modules AND "rule_domain" IN_LIST solaris_enabled_modules AND
                   "rule_cidr" IN_LIST solaris_enabled_modules AND "rule_port" IN_LIST solaris_enabled_modules)
                    add_test(NAME ruleset_acceptance_contract COMMAND "${Python3_EXECUTABLE}"
                        "${PROJECT_SOURCE_DIR}/tests/support/config/ruleset_acceptance.py"
                        "$<TARGET_FILE:solaris_runtime_proxy_tests>")
                    set_tests_properties(ruleset_acceptance_contract PROPERTIES TIMEOUT 90)
                endif()
                if(TARGET solaris_config_host)
                    if("rule_domain" IN_LIST solaris_enabled_modules)
                        if("group_select" IN_LIST solaris_enabled_modules AND "probe" IN_LIST solaris_enabled_modules)
                            add_test(NAME config_host_contract COMMAND "${Python3_EXECUTABLE}"
                                "${PROJECT_SOURCE_DIR}/tests/support/config/config_host.py"
                                "$<TARGET_FILE:solaris_config_host>"
                                "${PROJECT_SOURCE_DIR}/examples/config_host.conf"
                                "${PROJECT_SOURCE_DIR}/examples/config_host_reload.conf")
                            set_tests_properties(config_host_contract PROPERTIES TIMEOUT 90)
                        endif()
                        if("rule_cidr" IN_LIST solaris_enabled_modules AND "dns_udp" IN_LIST solaris_enabled_modules AND
                           "dns_tcp" IN_LIST solaris_enabled_modules)
                            set(dns_roles_args)
                            if(SOLARIS_ENABLE_SOCKS5)
                                list(APPEND dns_roles_args --socks5-outbound)
                            endif()
                            add_test(NAME config_dns_roles_contract COMMAND "${Python3_EXECUTABLE}"
                                "${PROJECT_SOURCE_DIR}/tests/support/config/dns_roles.py"
                                "$<TARGET_FILE:solaris_config_host>" ${dns_roles_args})
                            set_tests_properties(config_dns_roles_contract PROPERTIES TIMEOUT 90 LABELS "m3;M3-D04")
                        endif()
                        if("dns_listener" IN_LIST solaris_enabled_modules AND "dns_udp" IN_LIST solaris_enabled_modules)
                            add_test(NAME config_dns_fakeip_contract COMMAND "${Python3_EXECUTABLE}"
                                "${PROJECT_SOURCE_DIR}/tests/support/config/dns_fakeip.py"
                                "$<TARGET_FILE:solaris_config_host>")
                            set_tests_properties(config_dns_fakeip_contract PROPERTIES TIMEOUT 120
                                LABELS "m3;M3-F01;M3-F02;M3-F03")
                            if("socks5" IN_LIST solaris_enabled_modules AND "group_select" IN_LIST solaris_enabled_modules
                               AND "probe" IN_LIST solaris_enabled_modules)
                                # GLOBAL membership, global-mode bypass incl. Fake-IP, nested/chained probes.
                                set(global_mode_args)
                                if("proxy_chain" IN_LIST solaris_enabled_modules)
                                    list(APPEND global_mode_args --chain)
                                endif()
                                add_test(NAME config_global_mode_contract COMMAND "${Python3_EXECUTABLE}"
                                    "${PROJECT_SOURCE_DIR}/tests/support/config/global_mode.py"
                                    "$<TARGET_FILE:solaris_config_host>" ${global_mode_args})
                                set_tests_properties(config_global_mode_contract PROPERTIES TIMEOUT 120)
                            endif()
                        endif()
                        if("dns_dot" IN_LIST solaris_enabled_modules AND "dns_tcp" IN_LIST solaris_enabled_modules AND
                           "socks5" IN_LIST solaris_enabled_modules)
                            set(dns_encrypted_args)
                            if("dns_listener" IN_LIST solaris_enabled_modules AND TARGET solaris_dns_doh_peer)
                                list(APPEND dns_encrypted_args --doh-peer "${solaris_doh_peer}")
                            endif()
                            add_test(NAME config_dns_encrypted_contract COMMAND "${Python3_EXECUTABLE}"
                                "${PROJECT_SOURCE_DIR}/tests/support/config/dns_encrypted.py"
                                "$<TARGET_FILE:solaris_config_host>" ${dns_encrypted_args})
                            set_tests_properties(config_dns_encrypted_contract PROPERTIES TIMEOUT 180
                                LABELS "m3;M3-D05;M3-D04")
                        endif()
                    endif()
                endif()
            endif()
            add_executable(solaris_proxy_inbound_tests tests/contracts/inbound/proxy/inbound.c)
            solaris_configure_target(solaris_proxy_inbound_tests)
            target_include_directories(solaris_proxy_inbound_tests PRIVATE src tests)
            target_link_libraries(solaris_proxy_inbound_tests PRIVATE solaris_test_core)
            add_test(NAME proxy_inbound_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/inbound/proxy/inbound.py" "$<TARGET_FILE:solaris_proxy_inbound_tests>")
            set_tests_properties(proxy_inbound_contract PROPERTIES TIMEOUT 90)
            add_test(NAME websocket_inbound_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/inbound/proxy/websocket.py" "$<TARGET_FILE:solaris_proxy_inbound_tests>")
            set_tests_properties(websocket_inbound_contract PROPERTIES TIMEOUT 90 SKIP_RETURN_CODE 77)
        endif()
        if(MSVC)
            find_program(solaris_llhttp_nm NAMES llvm-nm HINTS "$ENV{ProgramFiles}/LLVM/bin" REQUIRED)
        else()
            set(solaris_llhttp_nm "${CMAKE_NM}")
        endif()
        add_test(NAME llhttp_private_symbols COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/scripts/verify/private_symbols.py"
            --nm "${solaris_llhttp_nm}" "$<TARGET_FILE:solaris_llhttp>" --prefix solaris_llhttp)
    endif()
    if(SOLARIS_ENABLE_DIRECT AND SOLARIS_ENABLE_BLOCK)
        add_executable(solaris_tproxy_config_tests tests/sdk/tproxy_config.c)
        solaris_configure_target(solaris_tproxy_config_tests)
        target_link_libraries(solaris_tproxy_config_tests PRIVATE Solaris::core)
        if(NOT SOLARIS_ENABLE_TPROXY)
            target_compile_definitions(solaris_tproxy_config_tests PRIVATE SOLARIS_TEST_TPROXY_DISABLED)
        elseif("sniff_stage" IN_LIST solaris_enabled_modules)
            target_compile_definitions(solaris_tproxy_config_tests PRIVATE SOLARIS_TEST_TPROXY_SNIFF)
        endif()
        add_test(NAME tproxy_config_contract COMMAND solaris_tproxy_config_tests)
        set_tests_properties(tproxy_config_contract PROPERTIES TIMEOUT 30)
    endif()
    if("tproxy" IN_LIST solaris_enabled_modules)
        add_executable(solaris_tproxy_socket_tests tests/contracts/inbound/tproxy/socket.c)
        solaris_configure_target(solaris_tproxy_socket_tests)
        target_include_directories(solaris_tproxy_socket_tests PRIVATE src)
        target_link_libraries(solaris_tproxy_socket_tests PRIVATE solaris_test_core)
        add_test(NAME tproxy_socket_contract COMMAND solaris_tproxy_socket_tests)
        set_tests_properties(tproxy_socket_contract PROPERTIES TIMEOUT 30)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND SOLARIS_ENABLE_DIRECT AND SOLARIS_ENABLE_BLOCK AND
           "rule_domain" IN_LIST solaris_enabled_modules AND "rule_cidr" IN_LIST solaris_enabled_modules AND
           "dns_listener" IN_LIST solaris_enabled_modules AND "dns_udp" IN_LIST solaris_enabled_modules)
            add_executable(solaris_tproxy_linux_tests tests/sdk/tproxy_linux.c)
            solaris_configure_target(solaris_tproxy_linux_tests)
            target_link_libraries(solaris_tproxy_linux_tests PRIVATE Solaris::core)
            add_test(NAME tproxy_linux_real_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/inbound/tproxy/linux_real.py" "$<TARGET_FILE:solaris_tproxy_linux_tests>")
            set_tests_properties(tproxy_linux_real_contract PROPERTIES TIMEOUT 90 SKIP_RETURN_CODE 77)
        endif()
    endif()
    if("ip_packet" IN_LIST solaris_enabled_modules)
        add_executable(solaris_ip_packet_tests tests/contracts/inbound/tun/ip.c)
        solaris_configure_target(solaris_ip_packet_tests)
        target_include_directories(solaris_ip_packet_tests PRIVATE src tests)
        target_link_libraries(solaris_ip_packet_tests PRIVATE solaris_test_core)
        add_test(NAME ip_packet_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/inbound/tun/ip.py" "$<TARGET_FILE:solaris_ip_packet_tests>")
        set_tests_properties(ip_packet_contract PROPERTIES TIMEOUT 30)
    endif()
    if(SOLARIS_ENABLE_DIRECT AND SOLARIS_ENABLE_BLOCK AND "rule_domain" IN_LIST solaris_enabled_modules AND
       "dns_udp" IN_LIST solaris_enabled_modules)
        add_executable(solaris_tun_sdk_tests tests/sdk/tun.c)
        solaris_configure_target(solaris_tun_sdk_tests)
        target_link_libraries(solaris_tun_sdk_tests PRIVATE Solaris::core)
        foreach(backend lwip system)
            if("tun_${backend}" IN_LIST solaris_enabled_modules)
                add_test(NAME tun_sdk_${backend}_contract COMMAND "${Python3_EXECUTABLE}"
                    "${PROJECT_SOURCE_DIR}/tests/support/inbound/tun/sdk.py" "$<TARGET_FILE:solaris_tun_sdk_tests>"
                    ${backend} "$<BOOL:${SOLARIS_ENABLE_TUN_SYSTEM}>")
                set_tests_properties(tun_sdk_${backend}_contract PROPERTIES TIMEOUT 60 LABELS "m3;M3-C01;M3-T01;M3-T02;M3-T03")
            endif()
        endforeach()
        if("tun_lwip" IN_LIST solaris_enabled_modules)
            add_test(NAME tun_sdk_lwip_performance_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/inbound/tun/performance.py" "$<TARGET_FILE:solaris_tun_sdk_tests>")
            set_tests_properties(tun_sdk_lwip_performance_contract PROPERTIES TIMEOUT 30)
        endif()
        if("tun_lwip" IN_LIST solaris_enabled_modules AND SOLARIS_ENABLE_RULE_CIDR AND
           SOLARIS_ENABLE_SNIFF_HTTP AND SOLARIS_ENABLE_SNIFF_TLS)
            add_test(NAME tun_sdk_sniff_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/inbound/tun/sniff.py" "$<TARGET_FILE:solaris_tun_sdk_tests>")
            set_tests_properties(tun_sdk_sniff_contract PROPERTIES TIMEOUT 45 LABELS "m3;M3-T04")
        endif()
        if("tun_lwip" IN_LIST solaris_enabled_modules AND "sniff_quic" IN_LIST solaris_enabled_modules AND
           SOLARIS_ENABLE_RULE_CIDR)
            add_test(NAME tun_sdk_quic_sniff_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/inbound/tun/quic.py" "$<TARGET_FILE:solaris_tun_sdk_tests>")
            set_tests_properties(tun_sdk_quic_sniff_contract PROPERTIES TIMEOUT 30 LABELS "m3;M3-T04")
        endif()
        if(UNIX AND "tun_lwip" IN_LIST solaris_enabled_modules)
            add_test(NAME tun_sdk_fd_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/inbound/tun/sdk_fd.py" "$<TARGET_FILE:solaris_tun_sdk_tests>")
            set_tests_properties(tun_sdk_fd_contract PROPERTIES TIMEOUT 30 LABELS "m3;M3-C01;M3-T03")
        endif()
        if(UNIX AND "tun_lwip" IN_LIST solaris_enabled_modules)
            # One-call apply, runtime LISTENER events, listener state, build contents and log text.
            find_package(Threads REQUIRED)
            add_executable(solaris_runtime_events_sdk_tests tests/sdk/runtime_events.c)
            solaris_configure_target(solaris_runtime_events_sdk_tests)
            target_link_libraries(solaris_runtime_events_sdk_tests PRIVATE Solaris::core Threads::Threads)
            add_test(NAME runtime_events_sdk_contract COMMAND solaris_runtime_events_sdk_tests)
            set_tests_properties(runtime_events_sdk_contract PROPERTIES TIMEOUT 30)
        endif()
        if("tun_lwip" IN_LIST solaris_enabled_modules AND "tun_system" IN_LIST solaris_enabled_modules)
            add_test(NAME tun_linux_real_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/inbound/tun/linux_real.py" "$<TARGET_FILE:solaris_tun_sdk_tests>"
                "$<BOOL:${SOLARIS_ENABLE_SNIFF_TLS}>")
            set_tests_properties(tun_linux_real_contract PROPERTIES TIMEOUT 90 LABELS "m3;M3-T01;M3-T02;M3-T03;M3-T04")
        endif()
        if(NOT SOLARIS_ENABLE_TUN)
            add_test(NAME tun_sdk_trim_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/inbound/tun/sdk.py" "$<TARGET_FILE:solaris_tun_sdk_tests>" off)
            set_tests_properties(tun_sdk_trim_contract PROPERTIES TIMEOUT 30 LABELS "m3;M3-C01;M3-B01")
        endif()
    endif()
    if("tun" IN_LIST solaris_enabled_modules)
        if("tun_lwip" IN_LIST solaris_enabled_modules)
            add_executable(solaris_tun_udp_bridge_tests tests/contracts/inbound/tun/udp_bridge.c)
            solaris_configure_target(solaris_tun_udp_bridge_tests)
            target_include_directories(solaris_tun_udp_bridge_tests PRIVATE src tests)
            target_link_libraries(solaris_tun_udp_bridge_tests PRIVATE solaris_test_core)
            add_test(NAME tun_udp_bridge_contract COMMAND solaris_tun_udp_bridge_tests)
            set_tests_properties(tun_udp_bridge_contract PROPERTIES TIMEOUT 30 LABELS "m3;M3-T02;M3-L03")
        endif()
        if("tun_system" IN_LIST solaris_enabled_modules)
            add_executable(solaris_tun_system_tests tests/contracts/inbound/tun/system.c)
            solaris_configure_target(solaris_tun_system_tests)
            target_include_directories(solaris_tun_system_tests PRIVATE src tests)
            target_link_libraries(solaris_tun_system_tests PRIVATE solaris_test_core)
            add_test(NAME tun_system_contract COMMAND solaris_tun_system_tests)
            set_tests_properties(tun_system_contract PROPERTIES TIMEOUT 60)
        endif()
        add_executable(solaris_tun_wintun_tests tests/contracts/inbound/tun/device_wintun.c)
        solaris_configure_target(solaris_tun_wintun_tests)
        target_include_directories(solaris_tun_wintun_tests PRIVATE src tests)
        target_link_libraries(solaris_tun_wintun_tests PRIVATE solaris_test_core)
        add_test(NAME tun_wintun_contract COMMAND solaris_tun_wintun_tests)
        set_tests_properties(tun_wintun_contract PROPERTIES TIMEOUT 30)
        if(UNIX)
            add_executable(solaris_tun_fd_tests tests/contracts/inbound/tun/device_fd.c)
            solaris_configure_target(solaris_tun_fd_tests)
            target_include_directories(solaris_tun_fd_tests PRIVATE src tests)
            target_link_libraries(solaris_tun_fd_tests PRIVATE solaris_test_core)
            add_test(NAME tun_fd_contract COMMAND solaris_tun_fd_tests)
            set_tests_properties(tun_fd_contract PROPERTIES TIMEOUT 30)
        endif()
        if(APPLE)
            add_executable(solaris_tun_apple_tests tests/contracts/inbound/tun/apple.c)
            solaris_configure_target(solaris_tun_apple_tests)
            target_include_directories(solaris_tun_apple_tests PRIVATE src tests)
            target_link_libraries(solaris_tun_apple_tests PRIVATE solaris_test_core)
            add_test(NAME tun_apple_contract COMMAND solaris_tun_apple_tests)
            set_tests_properties(tun_apple_contract PROPERTIES TIMEOUT 30 LABELS "m3;M3-P02")
        endif()
    endif()
    if("tun_lwip" IN_LIST solaris_enabled_modules)
        if(NOT MSVC)
            add_test(NAME lwip_private_symbols COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/scripts/verify/private_symbols.py"
                --nm "${CMAKE_NM}" --prefix solaris_lwip "$<TARGET_FILE:solaris_lwip>")
        endif()
        if("direct" IN_LIST solaris_enabled_modules)
            add_executable(solaris_tun_inbound_tests tests/contracts/inbound/tun/inbound.c)
            solaris_configure_target(solaris_tun_inbound_tests)
            target_include_directories(solaris_tun_inbound_tests PRIVATE src tests)
            target_link_libraries(solaris_tun_inbound_tests PRIVATE solaris_test_core)
            add_test(NAME tun_inbound_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/inbound/tun/inbound.py" "$<TARGET_FILE:solaris_tun_inbound_tests>")
            set_tests_properties(tun_inbound_contract PROPERTIES TIMEOUT 60)
        endif()
        add_executable(solaris_tun_lwip_tests tests/contracts/inbound/tun/lwip.c)
        solaris_configure_target(solaris_tun_lwip_tests)
        target_include_directories(solaris_tun_lwip_tests PRIVATE src tests)
        target_link_libraries(solaris_tun_lwip_tests PRIVATE solaris_test_core)
        add_test(NAME tun_lwip_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/inbound/tun/lwip.py" "$<TARGET_FILE:solaris_tun_lwip_tests>")
        set_tests_properties(tun_lwip_contract PROPERTIES TIMEOUT 60)
    endif()
    if("tls" IN_LIST solaris_enabled_modules)
        add_executable(solaris_tls_patch_tests tests/contracts/transport/tls_patch.c)
        solaris_configure_target(solaris_tls_patch_tests)
        target_link_libraries(solaris_tls_patch_tests PRIVATE ssl crypto)
        add_test(NAME tls_patch_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/transport/tls_patch.py" "$<TARGET_FILE:solaris_tls_patch_tests>")
        set_tests_properties(tls_patch_contract PROPERTIES TIMEOUT 30)
        add_executable(solaris_tls_record_patch_tests tests/contracts/transport/tls_record_patch.c)
        solaris_configure_target(solaris_tls_record_patch_tests)
        target_include_directories(solaris_tls_record_patch_tests PRIVATE tests)
        target_link_libraries(solaris_tls_record_patch_tests PRIVATE ssl crypto)
        add_test(NAME tls_record_patch_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/transport/tls_patch.py" "$<TARGET_FILE:solaris_tls_record_patch_tests>")
        set_tests_properties(tls_record_patch_contract PROPERTIES TIMEOUT 30)
        add_executable(solaris_tls_key_patch_tests tests/contracts/transport/tls_key_patch.c)
        solaris_configure_target(solaris_tls_key_patch_tests)
        target_include_directories(solaris_tls_key_patch_tests PRIVATE tests)
        target_link_libraries(solaris_tls_key_patch_tests PRIVATE ssl crypto)
        add_test(NAME tls_key_patch_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/transport/tls_patch.py" "$<TARGET_FILE:solaris_tls_key_patch_tests>")
        set_tests_properties(tls_key_patch_contract PROPERTIES TIMEOUT 30)
        add_executable(solaris_tls_resumption_patch_tests tests/contracts/transport/tls_resumption_patch.c)
        solaris_configure_target(solaris_tls_resumption_patch_tests)
        target_include_directories(solaris_tls_resumption_patch_tests PRIVATE tests)
        target_link_libraries(solaris_tls_resumption_patch_tests PRIVATE ssl crypto)
        add_test(NAME tls_resumption_patch_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/transport/tls_patch.py" "$<TARGET_FILE:solaris_tls_resumption_patch_tests>")
        set_tests_properties(tls_resumption_patch_contract PROPERTIES TIMEOUT 30)
        add_executable(solaris_tls_session_cache_tests tests/contracts/transport/tls_session_cache.c)
        solaris_configure_target(solaris_tls_session_cache_tests)
        target_include_directories(solaris_tls_session_cache_tests PRIVATE src tests)
        target_link_libraries(solaris_tls_session_cache_tests PRIVATE solaris_test_core)
        add_test(NAME tls_session_cache_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/transport/tls_patch.py" "$<TARGET_FILE:solaris_tls_session_cache_tests>" --rsa)
        set_tests_properties(tls_session_cache_contract PROPERTIES TIMEOUT 30)
        add_executable(solaris_tls_policy_patch_tests tests/contracts/transport/tls_policy_patch.c)
        solaris_configure_target(solaris_tls_policy_patch_tests)
        target_link_libraries(solaris_tls_policy_patch_tests PRIVATE ssl crypto)
        add_test(NAME tls_policy_patch_contract COMMAND solaris_tls_policy_patch_tests)
        set_tests_properties(tls_policy_patch_contract PROPERTIES TIMEOUT 30)
        # The protocol algorithms here are test consumers of the private TLS
        # seams. They do not add unimplemented outbound/configuration entries.
        add_library(solaris_tls_fixture_blake3 STATIC
            third_party/blake3/blake3.c third_party/blake3/blake3_dispatch.c third_party/blake3/blake3_portable.c)
        set_target_properties(solaris_tls_fixture_blake3 PROPERTIES POSITION_INDEPENDENT_CODE ON)
        target_include_directories(solaris_tls_fixture_blake3 PUBLIC third_party/blake3)
        target_compile_definitions(solaris_tls_fixture_blake3 PRIVATE
            BLAKE3_NO_SSE2 BLAKE3_NO_SSE41 BLAKE3_NO_AVX2 BLAKE3_NO_AVX512 BLAKE3_USE_NEON=0)
        add_executable(solaris_tls_profiles_tests tests/contracts/transport/tls_profiles.c
            tests/support/transport/tls_profiles/profile.c tests/support/transport/tls_profiles/records.c)
        solaris_configure_target(solaris_tls_profiles_tests)
        target_include_directories(solaris_tls_profiles_tests PRIVATE tests)
        target_link_libraries(solaris_tls_profiles_tests PRIVATE ssl crypto uv_a solaris_tls_fixture_blake3)
        find_program(GO_EXECUTABLE go REQUIRED)
        set(solaris_tls_profiles_peer "${PROJECT_BINARY_DIR}/reference-tools/tls-profiles-peer${CMAKE_EXECUTABLE_SUFFIX}")
        add_custom_command(OUTPUT "${solaris_tls_profiles_peer}"
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${PROJECT_BINARY_DIR}/reference-tools"
            COMMAND "${GO_EXECUTABLE}" build -mod=readonly -trimpath -o "${solaris_tls_profiles_peer}" .
            WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}/tests/support/transport/tls_profiles_peer"
            DEPENDS tests/support/transport/tls_profiles_peer/go.mod tests/support/transport/tls_profiles_peer/go.sum
                tests/support/transport/tls_profiles_peer/main.go VERBATIM)
        add_custom_target(solaris_tls_profiles_peer ALL DEPENDS "${solaris_tls_profiles_peer}")
        add_test(NAME tls_profiles_interop_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/transport/tls_profiles.py" "$<TARGET_FILE:solaris_tls_profiles_tests>"
            --peer "${solaris_tls_profiles_peer}")
        set_tests_properties(tls_profiles_interop_contract PROPERTIES TIMEOUT 180)
        add_test(NAME tls_recipe_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/contracts/transport/tls_recipe.py")
        set_tests_properties(tls_recipe_contract PROPERTIES TIMEOUT 30)
        add_executable(solaris_tls_tests tests/contracts/transport/tls.c)
        solaris_configure_target(solaris_tls_tests)
        target_include_directories(solaris_tls_tests PRIVATE src tests)
        target_link_libraries(solaris_tls_tests PRIVATE solaris_test_core)
        add_test(NAME tls_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/transport/tls_peers.py" "$<TARGET_FILE:solaris_tls_tests>")
        set_tests_properties(tls_contract PROPERTIES TIMEOUT 30)
        # The OS trust store next to host PEM; also runs with the module pruned.
        add_executable(solaris_tls_system_roots_tests tests/contracts/transport/tls_system_roots.c)
        solaris_configure_target(solaris_tls_system_roots_tests)
        target_include_directories(solaris_tls_system_roots_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
        target_link_libraries(solaris_tls_system_roots_tests PRIVATE solaris_test_core)
        add_test(NAME tls_system_roots_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/transport/tls_system_roots.py"
            "$<TARGET_FILE:solaris_tls_system_roots_tests>")
        set_tests_properties(tls_system_roots_contract PROPERTIES TIMEOUT 90)
        add_executable(solaris_tls_client_hello_tests tests/contracts/transport/tls_client_hello.c)
        solaris_configure_target(solaris_tls_client_hello_tests)
        target_include_directories(solaris_tls_client_hello_tests PRIVATE src tests)
        target_link_libraries(solaris_tls_client_hello_tests PRIVATE solaris_test_core)
        set(solaris_tls_client_hello_modes)
        if("reality" IN_LIST solaris_enabled_modules)
            list(APPEND solaris_tls_client_hello_modes --reality)
        endif()
        if("plugin_shadow_tls" IN_LIST solaris_enabled_modules)
            list(APPEND solaris_tls_client_hello_modes --shadow)
        endif()
        add_test(NAME tls_client_hello_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/transport/tls_client_hello.py" "$<TARGET_FILE:solaris_tls_client_hello_tests>"
            "${PROJECT_SOURCE_DIR}/tests/support/transport/chrome_159.0.8154.59.json" ${solaris_tls_client_hello_modes})
        set_tests_properties(tls_client_hello_contract PROPERTIES TIMEOUT 45)
        add_executable(solaris_tls_raw_tests tests/contracts/transport/tls_raw.c)
        solaris_configure_target(solaris_tls_raw_tests)
        target_include_directories(solaris_tls_raw_tests PRIVATE src tests)
        target_link_libraries(solaris_tls_raw_tests PRIVATE solaris_test_core)
        add_test(NAME tls_raw_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/transport/tls_raw.py" "$<TARGET_FILE:solaris_tls_raw_tests>")
        set_tests_properties(tls_raw_contract PROPERTIES TIMEOUT 45)
        add_test(NAME crypto_symbols COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/scripts/verify/crypto_symbols.py"
            --go "${GO_EXECUTABLE}" --source "${solaris_bssl_SOURCE_DIR}"
            "$<TARGET_FILE:ssl>" "$<TARGET_FILE:crypto>")
        set_tests_properties(crypto_symbols PROPERTIES TIMEOUT 60)
        if(MSVC)
            find_program(solaris_brotli_nm NAMES llvm-nm HINTS "$ENV{ProgramFiles}/LLVM/bin" REQUIRED)
        else()
            set(solaris_brotli_nm "${CMAKE_NM}")
        endif()
        add_test(NAME brotli_private_symbols COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/scripts/verify/private_symbols.py"
            --nm "${solaris_brotli_nm}" "$<TARGET_FILE:solaris_brotli>" --prefix solaris_brotli)
        set_tests_properties(brotli_private_symbols PROPERTIES TIMEOUT 30)
    endif()
    if("shadowsocks" IN_LIST solaris_enabled_modules)
        add_executable(solaris_shadow_tls_config_tests tests/sdk/shadow_tls_config.c)
        solaris_configure_target(solaris_shadow_tls_config_tests)
        target_link_libraries(solaris_shadow_tls_config_tests PRIVATE Solaris::core)
        if("plugin_shadow_tls" IN_LIST solaris_enabled_modules)
            add_test(NAME shadow_tls_config_contract COMMAND solaris_shadow_tls_config_tests enabled)
        else()
            add_test(NAME shadow_tls_config_contract COMMAND solaris_shadow_tls_config_tests trimmed)
        endif()
        set_tests_properties(shadow_tls_config_contract PROPERTIES TIMEOUT 30 LABELS "cfg;M5-02;shadow-tls")
    endif()
    if("trojan" IN_LIST solaris_enabled_modules)
        add_executable(solaris_trojan_codec_tests tests/contracts/outbound/trojan/codec.c)
        solaris_configure_target(solaris_trojan_codec_tests)
        target_include_directories(solaris_trojan_codec_tests PRIVATE src)
        target_link_libraries(solaris_trojan_codec_tests PRIVATE solaris_test_core)
        add_test(NAME trojan_codec_contract COMMAND solaris_trojan_codec_tests)
        set_tests_properties(trojan_codec_contract PROPERTIES TIMEOUT 30 LABELS "M5-01;trojan")
        add_executable(solaris_trojan_config_tests tests/sdk/trojan_config.c)
        solaris_configure_target(solaris_trojan_config_tests)
        target_link_libraries(solaris_trojan_config_tests PRIVATE Solaris::core)
        add_test(NAME trojan_config_contract COMMAND solaris_trojan_config_tests)
        set_tests_properties(trojan_config_contract PROPERTIES TIMEOUT 30 LABELS "cfg;M5-01;trojan")
    endif()
    if("naive" IN_LIST solaris_enabled_modules)
        add_executable(solaris_naive_protocol_tests tests/contracts/outbound/naive/protocol.c)
        solaris_configure_target(solaris_naive_protocol_tests)
        target_include_directories(solaris_naive_protocol_tests PRIVATE src)
        target_link_libraries(solaris_naive_protocol_tests PRIVATE solaris_test_core)
        add_test(NAME naive_protocol_contract COMMAND solaris_naive_protocol_tests)
        set_tests_properties(naive_protocol_contract PROPERTIES TIMEOUT 30 LABELS "M5-04;naive;wire")
        if(SOLARIS_ENABLE_DIRECT AND SOLARIS_ENABLE_BLOCK)
            add_executable(solaris_naive_config_tests tests/sdk/naive_config.c)
            solaris_configure_target(solaris_naive_config_tests)
            target_link_libraries(solaris_naive_config_tests PRIVATE Solaris::core)
            if("reality" IN_LIST solaris_enabled_modules)
                set(solaris_naive_config_args reality)
            endif()
            add_test(NAME naive_config_contract COMMAND solaris_naive_config_tests ${solaris_naive_config_args})
            set_tests_properties(naive_config_contract PROPERTIES TIMEOUT 30 LABELS "cfg;M5-04;naive")
        endif()
    endif()
    if("vless" IN_LIST solaris_enabled_modules OR "anytls" IN_LIST solaris_enabled_modules OR "socks5" IN_LIST solaris_enabled_modules)
        add_executable(solaris_reality_config_tests tests/sdk/reality_config.c)
        solaris_configure_target(solaris_reality_config_tests)
        target_link_libraries(solaris_reality_config_tests PRIVATE Solaris::core)
        if("tls" IN_LIST solaris_enabled_modules AND "reality" IN_LIST solaris_enabled_modules)
            set(solaris_reality_config_mode enabled)
        else()
            set(solaris_reality_config_mode trimmed)
        endif()
        foreach(protocol vless anytls socks5)
            if(protocol IN_LIST solaris_enabled_modules)
                add_test(NAME reality_config_${protocol}_contract COMMAND solaris_reality_config_tests
                    ${protocol} ${solaris_reality_config_mode})
                set_tests_properties(reality_config_${protocol}_contract PROPERTIES TIMEOUT 30 LABELS "cfg;M5-02;reality")
            endif()
        endforeach()
    endif()
    if("vless" IN_LIST solaris_enabled_modules OR "shadowsocks" IN_LIST solaris_enabled_modules OR
       "anytls" IN_LIST solaris_enabled_modules OR "socks5" IN_LIST solaris_enabled_modules OR
       (("trojan" IN_LIST solaris_enabled_modules OR "naive" IN_LIST solaris_enabled_modules) AND
        TARGET solaris_runtime_proxy_tests AND SOLARIS_ENABLE_PROXY_INBOUND AND SOLARIS_ENABLE_DIRECT AND SOLARIS_ENABLE_BLOCK))
        string(JSON solaris_peer_version GET "${solaris_dependency_lock}" reference_sing_box version)
        set(SOLARIS_REFERENCE_PEER "" CACHE FILEPATH "Existing pinned sing-box test peer (with_utls for REALITY); empty builds the pinned source")
        if(NOT SOLARIS_REFERENCE_PEER)
            find_program(GO_EXECUTABLE go REQUIRED)
            set(solaris_peer "${PROJECT_BINARY_DIR}/reference-tools/sing-box${CMAKE_EXECUTABLE_SUFFIX}")
            add_custom_command(OUTPUT "${solaris_peer}"
                COMMAND "${CMAKE_COMMAND}" -E make_directory "${PROJECT_BINARY_DIR}/reference-tools"
                COMMAND "${CMAKE_COMMAND}" -E env "GOBIN=${PROJECT_BINARY_DIR}/reference-tools"
                    "${GO_EXECUTABLE}" install -trimpath -tags=with_utls
                    "-ldflags=-X github.com/sagernet/sing-box/constant.Version=${solaris_peer_version}"
                    "github.com/sagernet/sing-box/cmd/sing-box@${solaris_peer_version}"
                DEPENDS "${PROJECT_SOURCE_DIR}/dependencies/lock.json" "${PROJECT_SOURCE_DIR}/CMakeLists.txt" VERBATIM)
            add_custom_target(solaris_reference_peer ALL DEPENDS "${solaris_peer}")
        else()
            set(solaris_peer "${SOLARIS_REFERENCE_PEER}")
        endif()
        if(SOLARIS_ENABLE_BLOCK AND TARGET solaris_runtime_proxy_tests AND "proxy_inbound" IN_LIST solaris_enabled_modules AND
           "vless" IN_LIST solaris_enabled_modules AND "shadowsocks" IN_LIST solaris_enabled_modules AND
           "anytls" IN_LIST solaris_enabled_modules AND "socks5" IN_LIST solaris_enabled_modules AND
           "probe" IN_LIST solaris_enabled_modules)
            add_test(NAME runtime_protocol_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/config/runtime_protocol.py"
                "$<TARGET_FILE:solaris_runtime_proxy_tests>"
                --peer "${solaris_peer}" --version "${solaris_peer_version}")
            set_tests_properties(runtime_protocol_contract PROPERTIES TIMEOUT 150)
        endif()
        if("trojan" IN_LIST solaris_enabled_modules AND "proxy_inbound" IN_LIST solaris_enabled_modules)
            add_test(NAME trojan_interop_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/config/runtime_trojan.py" "$<TARGET_FILE:solaris_runtime_proxy_tests>"
                --peer "${solaris_peer}" --version "${solaris_peer_version}")
            set_tests_properties(trojan_interop_contract PROPERTIES TIMEOUT 90 LABELS "interop;M5-01;trojan")
        endif()
        if("naive" IN_LIST solaris_enabled_modules AND TARGET solaris_runtime_proxy_tests AND
           SOLARIS_ENABLE_DIRECT AND SOLARIS_ENABLE_BLOCK AND SOLARIS_ENABLE_PROXY_INBOUND)
            add_test(NAME naive_interop_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/config/runtime_naive.py" "$<TARGET_FILE:solaris_runtime_proxy_tests>"
                --peer "${solaris_peer}" --version "${solaris_peer_version}")
            set_tests_properties(naive_interop_contract PROPERTIES TIMEOUT 90 LABELS "interop;M5-04;naive")
        endif()
        add_executable(solaris_proxy_tests tests/contracts/outbound/stream.c)
        solaris_configure_target(solaris_proxy_tests)
        target_include_directories(solaris_proxy_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
        target_link_libraries(solaris_proxy_tests PRIVATE solaris_test_core)
        add_executable(solaris_proxy_udp_tests tests/contracts/outbound/datagram.c)
        solaris_configure_target(solaris_proxy_udp_tests)
        target_include_directories(solaris_proxy_udp_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
        target_link_libraries(solaris_proxy_udp_tests PRIVATE solaris_test_core)
        add_executable(solaris_proxy_association_tests tests/contracts/flow/udp/proxy.c)
        solaris_configure_target(solaris_proxy_association_tests)
        target_include_directories(solaris_proxy_association_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
        target_link_libraries(solaris_proxy_association_tests PRIVATE solaris_test_core)
        foreach(case ss_native ss_uot vless_xudp anytls_uot socks5)
            if(case MATCHES "^ss_" AND NOT "shadowsocks" IN_LIST solaris_enabled_modules OR
               case STREQUAL "vless_xudp" AND NOT "vless" IN_LIST solaris_enabled_modules OR
               case STREQUAL "anytls_uot" AND NOT "anytls" IN_LIST solaris_enabled_modules OR
               case STREQUAL "socks5" AND NOT "socks5" IN_LIST solaris_enabled_modules)
                continue()
            endif()
            add_test(NAME fakeip_${case}_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/outbound/fakeip.py"
                "$<TARGET_FILE:solaris_proxy_association_tests>" "${solaris_peer}" "${case}")
            set_tests_properties(fakeip_${case}_contract PROPERTIES TIMEOUT 35 LABELS "m3;M3-F02")
        endforeach()
        if("socks5" IN_LIST solaris_enabled_modules)
            add_executable(solaris_socks5_codec_tests tests/contracts/outbound/socks5/codec.c)
            solaris_configure_target(solaris_socks5_codec_tests)
            target_include_directories(solaris_socks5_codec_tests PRIVATE src tests)
            target_link_libraries(solaris_socks5_codec_tests PRIVATE solaris_test_core)
            add_test(NAME socks5_codec_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/outbound/socks5/codec.py" "$<TARGET_FILE:solaris_socks5_codec_tests>")
            set_tests_properties(socks5_codec_contract PROPERTIES TIMEOUT 30)
            add_executable(solaris_socks5_stream_tests tests/contracts/outbound/socks5/stream.c)
            solaris_configure_target(solaris_socks5_stream_tests)
            target_include_directories(solaris_socks5_stream_tests PRIVATE src tests)
            target_link_libraries(solaris_socks5_stream_tests PRIVATE solaris_test_core)
            add_test(NAME socks5_stream_contract COMMAND solaris_socks5_stream_tests)
            set_tests_properties(socks5_stream_contract PROPERTIES TIMEOUT 30)
            add_executable(solaris_socks5_udp_tests tests/contracts/outbound/socks5/udp.c)
            solaris_configure_target(solaris_socks5_udp_tests)
            target_include_directories(solaris_socks5_udp_tests PRIVATE src tests)
            target_link_libraries(solaris_socks5_udp_tests PRIVATE solaris_test_core)
            add_test(NAME socks5_udp_contract COMMAND solaris_socks5_udp_tests)
            set_tests_properties(socks5_udp_contract PROPERTIES TIMEOUT 30)
            add_test(NAME socks5_interop_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/outbound/socks5/peers.py" "$<TARGET_FILE:solaris_proxy_tests>"
                --udp-client "$<TARGET_FILE:solaris_proxy_udp_tests>" --association-client "$<TARGET_FILE:solaris_proxy_association_tests>"
                --peer "${solaris_peer}" --version "${solaris_peer_version}")
            set_tests_properties(socks5_interop_contract PROPERTIES TIMEOUT 120)
        endif()
        if("vless" IN_LIST solaris_enabled_modules)
            string(JSON solaris_xray_version GET "${solaris_dependency_lock}" reference_xray version)
            string(JSON solaris_xray_module_version GET "${solaris_dependency_lock}" reference_xray module_version)
            string(JSON solaris_xray_revision GET "${solaris_dependency_lock}" reference_xray revision)
            set(SOLARIS_XRAY_REFERENCE_PEER "" CACHE FILEPATH "Existing pinned Xray test peer; empty builds pinned source")
            find_program(GO_EXECUTABLE go REQUIRED)
            if(NOT SOLARIS_XRAY_REFERENCE_PEER)
                set(solaris_xray_peer "${PROJECT_BINARY_DIR}/reference-tools/main${CMAKE_EXECUTABLE_SUFFIX}")
                add_custom_command(OUTPUT "${solaris_xray_peer}"
                    COMMAND "${CMAKE_COMMAND}" -E make_directory "${PROJECT_BINARY_DIR}/reference-tools"
                    COMMAND "${CMAKE_COMMAND}" -E env "GOBIN=${PROJECT_BINARY_DIR}/reference-tools"
                        "${GO_EXECUTABLE}" install -trimpath
                        "-ldflags=-X github.com/xtls/xray-core/core.build=${solaris_xray_revision}"
                        "github.com/xtls/xray-core/main@${solaris_xray_module_version}"
                    DEPENDS "${PROJECT_SOURCE_DIR}/dependencies/lock.json" VERBATIM)
                add_custom_target(solaris_xray_reference_peer ALL DEPENDS "${solaris_xray_peer}")
            else()
                set(solaris_xray_peer "${SOLARIS_XRAY_REFERENCE_PEER}")
            endif()
            set(solaris_vless_control "${PROJECT_BINARY_DIR}/reference-tools/vless-control${CMAKE_EXECUTABLE_SUFFIX}")
            add_custom_command(OUTPUT "${solaris_vless_control}"
                COMMAND "${CMAKE_COMMAND}" -E make_directory "${PROJECT_BINARY_DIR}/reference-tools"
                COMMAND "${GO_EXECUTABLE}" build -mod=readonly -trimpath -o "${solaris_vless_control}" .
                WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}/tests/support/outbound/vless/control"
                DEPENDS tests/support/outbound/vless/control/go.mod tests/support/outbound/vless/control/go.sum
                    tests/support/outbound/vless/control/main.go VERBATIM)
            add_custom_target(solaris_vless_control_peer ALL DEPENDS "${solaris_vless_control}")
            add_test(NAME proxy_interop_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/outbound/vless_peers.py" "$<TARGET_FILE:solaris_proxy_tests>"
                --peer "${solaris_peer}" --version "${solaris_peer_version}")
            set_tests_properties(proxy_interop_contract PROPERTIES TIMEOUT 120)
            add_test(NAME xudp_interop_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/outbound/vless/xudp.py" "$<TARGET_FILE:solaris_proxy_udp_tests>"
                --peer "${solaris_peer}" --version "${solaris_peer_version}" --xray "${solaris_xray_peer}"
                --xray-version "${solaris_xray_version}" --control "${solaris_vless_control}"
                --association-client "$<TARGET_FILE:solaris_proxy_association_tests>")
            set_tests_properties(xudp_interop_contract PROPERTIES TIMEOUT 120)
            foreach(kind recovery lifecycle)
                add_executable(solaris_vless_xudp_${kind}_tests tests/contracts/outbound/vless/xudp_${kind}.c)
                solaris_configure_target(solaris_vless_xudp_${kind}_tests)
                target_include_directories(solaris_vless_xudp_${kind}_tests PRIVATE src tests)
                target_link_libraries(solaris_vless_xudp_${kind}_tests PRIVATE solaris_test_core)
            endforeach()
            add_test(NAME xudp_recovery_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/outbound/vless/xudp_recovery.py"
                "$<TARGET_FILE:solaris_vless_xudp_recovery_tests>" --xray "${solaris_xray_peer}"
                --xray-version "${solaris_xray_version}")
            add_test(NAME xudp_recovery_lifecycle_contract COMMAND solaris_vless_xudp_lifecycle_tests)
            set_tests_properties(xudp_recovery_contract PROPERTIES TIMEOUT 120)
            set_tests_properties(xudp_recovery_lifecycle_contract PROPERTIES TIMEOUT 30)
            set(solaris_encryption_control "${PROJECT_BINARY_DIR}/reference-tools/encryption-control${CMAKE_EXECUTABLE_SUFFIX}")
            add_test(NAME vless_encryption_interop_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/outbound/vless/encryption.py" "$<TARGET_FILE:solaris_proxy_tests>"
                --peer "${solaris_xray_peer}" --version "${solaris_xray_version}"
                --udp-client "$<TARGET_FILE:solaris_proxy_udp_tests>" --association-client "$<TARGET_FILE:solaris_proxy_association_tests>"
                --control "${solaris_encryption_control}")
            set_tests_properties(vless_encryption_interop_contract PROPERTIES TIMEOUT 180)
            add_custom_command(OUTPUT "${solaris_encryption_control}"
                COMMAND "${CMAKE_COMMAND}" -E make_directory "${PROJECT_BINARY_DIR}/reference-tools"
                COMMAND "${GO_EXECUTABLE}" build -mod=readonly -trimpath -o "${solaris_encryption_control}" .
                WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}/tests/support/outbound/vless/encryption_control"
                DEPENDS tests/support/outbound/vless/encryption_control/go.mod tests/support/outbound/vless/encryption_control/go.sum
                    tests/support/outbound/vless/encryption_control/main.go tests/support/outbound/vless/encryption_control/probe.go
                    tests/support/outbound/vless/encryption_control/short.go VERBATIM)
            add_custom_target(solaris_encryption_control_peer ALL DEPENDS "${solaris_encryption_control}")
            add_executable(solaris_vless_encryption_tests tests/contracts/outbound/vless/encryption.c)
            solaris_configure_target(solaris_vless_encryption_tests)
            target_include_directories(solaris_vless_encryption_tests PRIVATE src tests)
            target_link_libraries(solaris_vless_encryption_tests PRIVATE solaris_test_core)
            add_test(NAME vless_encryption_codec_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/outbound/vless/encryption_codec.py" "$<TARGET_FILE:solaris_vless_encryption_tests>"
                --control "${solaris_encryption_control}")
            set_tests_properties(vless_encryption_codec_contract PROPERTIES TIMEOUT 60)
            add_test(NAME vless_vision_interop_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/outbound/vless/vision.py" "$<TARGET_FILE:solaris_proxy_tests>"
                --peer "${solaris_xray_peer}" --version "${solaris_xray_version}"
                --udp-client "$<TARGET_FILE:solaris_proxy_udp_tests>" --association-client "$<TARGET_FILE:solaris_proxy_association_tests>")
            set_tests_properties(vless_vision_interop_contract PROPERTIES TIMEOUT 120)
            add_executable(solaris_vless_vision_tests tests/contracts/outbound/vless/vision.c)
            solaris_configure_target(solaris_vless_vision_tests)
            target_include_directories(solaris_vless_vision_tests PRIVATE src tests)
            target_link_libraries(solaris_vless_vision_tests PRIVATE solaris_test_core)
            add_test(NAME vless_vision_codec_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/outbound/vless/vision_codec.py" "$<TARGET_FILE:solaris_vless_vision_tests>")
            set_tests_properties(vless_vision_codec_contract PROPERTIES TIMEOUT 30)
        endif()
        if("anytls" IN_LIST solaris_enabled_modules)
            add_executable(solaris_anytls_codec_tests tests/contracts/outbound/anytls/codec.c)
            solaris_configure_target(solaris_anytls_codec_tests)
            target_include_directories(solaris_anytls_codec_tests PRIVATE src tests)
            target_link_libraries(solaris_anytls_codec_tests PRIVATE solaris_test_core)
            add_test(NAME anytls_codec_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/outbound/anytls/codec.py" "$<TARGET_FILE:solaris_anytls_codec_tests>")
            set_tests_properties(anytls_codec_contract PROPERTIES TIMEOUT 30)
            add_test(NAME anytls_interop_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/outbound/anytls/peers.py" "$<TARGET_FILE:solaris_proxy_tests>"
                --udp-client "$<TARGET_FILE:solaris_proxy_udp_tests>" --peer "${solaris_peer}" --version "${solaris_peer_version}"
                --association-client "$<TARGET_FILE:solaris_proxy_association_tests>")
            set_tests_properties(anytls_interop_contract PROPERTIES TIMEOUT 120)
        endif()
        if("shadowsocks" IN_LIST solaris_enabled_modules)
            add_test(NAME blake3_symbols COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/scripts/verify/crypto_symbols.py"
                --go "${GO_EXECUTABLE}" --source "${solaris_bssl_SOURCE_DIR}" --prefix solaris_blake3
                "$<TARGET_FILE:solaris_blake3>")
            set_tests_properties(blake3_symbols PROPERTIES TIMEOUT 60)
            set(solaris_ss_control "${PROJECT_BINARY_DIR}/reference-tools/ss-control${CMAKE_EXECUTABLE_SUFFIX}")
            add_custom_command(OUTPUT "${solaris_ss_control}"
                COMMAND "${CMAKE_COMMAND}" -E make_directory "${PROJECT_BINARY_DIR}/reference-tools"
                COMMAND "${GO_EXECUTABLE}" build -mod=readonly -trimpath -o "${solaris_ss_control}" .
                WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}/tests/support/outbound/shadowsocks/control"
                DEPENDS tests/support/outbound/shadowsocks/control/go.mod tests/support/outbound/shadowsocks/control/go.sum tests/support/outbound/shadowsocks/control/main.go tests/support/outbound/shadowsocks/control/fixtures.go
                VERBATIM)
            add_custom_target(solaris_ss_control_peer ALL DEPENDS "${solaris_ss_control}")
            add_test(NAME parser_seed_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/contracts/fuzz/seeds.py" "${solaris_ss_control}")
            set_tests_properties(parser_seed_contract PROPERTIES TIMEOUT 40)
            add_executable(solaris_ss_codec_tests tests/contracts/outbound/shadowsocks/codec.c)
            solaris_configure_target(solaris_ss_codec_tests)
            target_include_directories(solaris_ss_codec_tests PRIVATE src tests)
            target_link_libraries(solaris_ss_codec_tests PRIVATE solaris_test_core)
            add_test(NAME shadowsocks_codec_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/outbound/shadowsocks/codec.py" "${solaris_ss_control}" "$<TARGET_FILE:solaris_ss_codec_tests>")
            set_tests_properties(shadowsocks_codec_contract PROPERTIES TIMEOUT 30)
            add_test(NAME shadowsocks_interop_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/outbound/shadowsocks/peers.py" "$<TARGET_FILE:solaris_proxy_tests>"
                --udp-client "$<TARGET_FILE:solaris_proxy_udp_tests>" --control "${solaris_ss_control}"
                --peer "${solaris_peer}" --version "${solaris_peer_version}"
                --association-client "$<TARGET_FILE:solaris_proxy_association_tests>")
            set_tests_properties(shadowsocks_interop_contract PROPERTIES TIMEOUT 120)
            if("proxy_inbound" IN_LIST solaris_enabled_modules AND "plugin_shadow_tls" IN_LIST solaris_enabled_modules)
                add_test(NAME runtime_shadow_tls_contract COMMAND "${Python3_EXECUTABLE}"
                    "${PROJECT_SOURCE_DIR}/tests/support/config/runtime_shadow_tls.py" "$<TARGET_FILE:solaris_runtime_proxy_tests>"
                    --peer "${solaris_peer}" --version "${solaris_peer_version}")
                set_tests_properties(runtime_shadow_tls_contract PROPERTIES TIMEOUT 120 LABELS "interop;M5-02;shadow-tls")
            endif()
        endif()
    endif()
    if("proxy_inbound" IN_LIST solaris_enabled_modules AND "reality" IN_LIST solaris_enabled_modules)
        if("vless" IN_LIST solaris_enabled_modules)
            add_test(NAME runtime_vless_reality_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/config/runtime_reality.py" "$<TARGET_FILE:solaris_runtime_proxy_tests>"
                --protocol vless --peer "${solaris_xray_peer}" --version "${solaris_xray_version}"
                --camouflage "${solaris_tls_profiles_peer}")
            set_tests_properties(runtime_vless_reality_contract PROPERTIES TIMEOUT 90 LABELS "interop;M5-02;reality")
        endif()
        if("anytls" IN_LIST solaris_enabled_modules)
            add_test(NAME runtime_anytls_reality_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/config/runtime_reality.py" "$<TARGET_FILE:solaris_runtime_proxy_tests>"
                --protocol anytls --peer "${solaris_peer}" --version "${solaris_peer_version}"
                --camouflage "${solaris_tls_profiles_peer}")
            set_tests_properties(runtime_anytls_reality_contract PROPERTIES TIMEOUT 90 LABELS "interop;M5-02;reality")
        endif()
        if("trojan" IN_LIST solaris_enabled_modules)
            add_test(NAME runtime_trojan_reality_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/config/runtime_reality.py" "$<TARGET_FILE:solaris_runtime_proxy_tests>"
                --protocol trojan --peer "${solaris_peer}" --version "${solaris_peer_version}"
                --camouflage "${solaris_tls_profiles_peer}")
            set_tests_properties(runtime_trojan_reality_contract PROPERTIES TIMEOUT 90 LABELS "interop;M5-02;reality;trojan")
        endif()
    endif()
    if("xhttp" IN_LIST solaris_enabled_modules)
        add_executable(solaris_xhttp_tests tests/contracts/transport/xhttp.c)
        solaris_configure_target(solaris_xhttp_tests)
        target_include_directories(solaris_xhttp_tests PRIVATE src)
        target_link_libraries(solaris_xhttp_tests PRIVATE solaris_test_core)
        add_test(NAME xhttp_request_contract COMMAND solaris_xhttp_tests)
        set_tests_properties(xhttp_request_contract PROPERTIES TIMEOUT 30 LABELS "M5-02;xhttp")
        if(SOLARIS_ENABLE_DIRECT AND SOLARIS_ENABLE_BLOCK AND "vless" IN_LIST solaris_enabled_modules AND
           "trojan" IN_LIST solaris_enabled_modules)
            add_executable(solaris_xhttp_config_tests tests/sdk/xhttp_config.c)
            solaris_configure_target(solaris_xhttp_config_tests)
            target_link_libraries(solaris_xhttp_config_tests PRIVATE Solaris::core)
            if("reality" IN_LIST solaris_enabled_modules)
                set(solaris_xhttp_config_args reality)
            endif()
            add_test(NAME xhttp_config_contract COMMAND solaris_xhttp_config_tests ${solaris_xhttp_config_args})
            set_tests_properties(xhttp_config_contract PROPERTIES TIMEOUT 30 LABELS "cfg;M5-02;xhttp")
        endif()
        if(TARGET solaris_runtime_proxy_tests AND "proxy_inbound" IN_LIST solaris_enabled_modules AND
           "vless" IN_LIST solaris_enabled_modules)
            find_program(GO_EXECUTABLE go REQUIRED)
            set(solaris_xhttp_peer "${PROJECT_BINARY_DIR}/reference-tools/xhttp-peer${CMAKE_EXECUTABLE_SUFFIX}")
            add_custom_command(OUTPUT "${solaris_xhttp_peer}"
                COMMAND "${CMAKE_COMMAND}" -E make_directory "${PROJECT_BINARY_DIR}/reference-tools"
                COMMAND "${GO_EXECUTABLE}" build -mod=readonly -trimpath -o "${solaris_xhttp_peer}" .
                WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}/tests/support/transport/xhttp_peer"
                DEPENDS tests/support/transport/xhttp_peer/go.mod tests/support/transport/xhttp_peer/main.go VERBATIM)
            add_custom_target(solaris_xhttp_peer ALL DEPENDS "${solaris_xhttp_peer}")
            add_test(NAME xhttp_wire_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/transport/xhttp_wire.py" "$<TARGET_FILE:solaris_runtime_proxy_tests>"
                --peer "${solaris_xhttp_peer}")
            set_tests_properties(xhttp_wire_contract PROPERTIES TIMEOUT 120 LABELS "M5-02;xhttp;wire")
            if(DEFINED solaris_xray_peer AND DEFINED solaris_tls_profiles_peer AND
               "reality" IN_LIST solaris_enabled_modules AND "trojan" IN_LIST solaris_enabled_modules)
                add_test(NAME runtime_xhttp_contract COMMAND "${Python3_EXECUTABLE}"
                    "${PROJECT_SOURCE_DIR}/tests/support/config/runtime_xhttp.py" "$<TARGET_FILE:solaris_runtime_proxy_tests>"
                    --peer "${solaris_xray_peer}" --version "${solaris_xray_version}"
                    --camouflage "${solaris_tls_profiles_peer}")
                set_tests_properties(runtime_xhttp_contract PROPERTIES TIMEOUT 300 LABELS "interop;M5-02;xhttp")
            endif()
        endif()
    endif()
    set(solaris_upgrade_networks)
    foreach(network ws httpupgrade grpc)
        if(network IN_LIST solaris_enabled_modules)
            list(APPEND solaris_upgrade_networks ${network})
        endif()
    endforeach()
    if(solaris_upgrade_networks)
        string(REPLACE ";" "," solaris_upgrade_network_list "${solaris_upgrade_networks}")
        add_executable(solaris_proxy_network_tests tests/contracts/transport/proxy_network.c)
        solaris_configure_target(solaris_proxy_network_tests)
        target_include_directories(solaris_proxy_network_tests PRIVATE src "${PROJECT_BINARY_DIR}/generated")
        target_link_libraries(solaris_proxy_network_tests PRIVATE solaris_test_core)
        add_test(NAME proxy_network_contract COMMAND solaris_proxy_network_tests ${solaris_upgrade_networks})
        set_tests_properties(proxy_network_contract PROPERTIES TIMEOUT 30 LABELS "M5-02;ws;httpupgrade;grpc")
        if(SOLARIS_ENABLE_DIRECT AND SOLARIS_ENABLE_BLOCK AND "vless" IN_LIST solaris_enabled_modules AND
           "trojan" IN_LIST solaris_enabled_modules)
            add_executable(solaris_proxy_network_config_tests tests/sdk/proxy_network_config.c)
            solaris_configure_target(solaris_proxy_network_config_tests)
            target_link_libraries(solaris_proxy_network_config_tests PRIVATE Solaris::core)
            set(solaris_proxy_network_config_args ${solaris_upgrade_networks})
            # Pruned modules are not passed, so their cases are skipped.
            foreach(module reality naive anytls)
                if(module IN_LIST solaris_enabled_modules)
                    list(APPEND solaris_proxy_network_config_args ${module})
                endif()
            endforeach()
            add_test(NAME proxy_network_config_contract COMMAND solaris_proxy_network_config_tests
                ${solaris_proxy_network_config_args})
            set_tests_properties(proxy_network_config_contract PROPERTIES TIMEOUT 30 LABELS "cfg;M5-02;ws;httpupgrade;grpc")
        endif()
        if(TARGET solaris_runtime_proxy_tests AND DEFINED solaris_xray_peer AND DEFINED solaris_tls_profiles_peer AND
           "proxy_inbound" IN_LIST solaris_enabled_modules AND "vless" IN_LIST solaris_enabled_modules AND
           "trojan" IN_LIST solaris_enabled_modules AND "reality" IN_LIST solaris_enabled_modules)
            add_test(NAME runtime_ws_grpc_contract COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/tests/support/config/runtime_ws_grpc.py" "$<TARGET_FILE:solaris_runtime_proxy_tests>"
                --peer "${solaris_xray_peer}" --version "${solaris_xray_version}"
                --camouflage "${solaris_tls_profiles_peer}" --networks "${solaris_upgrade_network_list}")
            set_tests_properties(runtime_ws_grpc_contract PROPERTIES TIMEOUT 300 LABELS "interop;M5-02;ws;httpupgrade;grpc")
        endif()
    endif()
    if(SOLARIS_ENABLE_BLOCK AND TARGET solaris_runtime_proxy_tests AND "proxy_inbound" IN_LIST solaris_enabled_modules AND
       "vless" IN_LIST solaris_enabled_modules AND "shadowsocks" IN_LIST solaris_enabled_modules AND
       "tls" IN_LIST solaris_enabled_modules AND "probe" IN_LIST solaris_enabled_modules)
        add_test(NAME runtime_advanced_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/config/runtime_advanced.py" "$<TARGET_FILE:solaris_runtime_proxy_tests>"
            --xray "${solaris_xray_peer}" --xray-version "${solaris_xray_version}"
            --peer "${solaris_peer}" --version "${solaris_peer_version}" --control "${solaris_vless_control}"
            --encryption-control "${solaris_encryption_control}")
        set_tests_properties(runtime_advanced_contract PROPERTIES TIMEOUT 300)
    endif()
    # Proxy chains end to end: pinned sing-box hops and exits, a pinned Xray
    # VLESS exit, and the SDK driver with a counting host socket policy.
    # Windows has no asynchronous socket policy yet (platform info reports
    # ENOTSUP), so the driver cannot create its engine there.
    if(NOT WIN32 AND "proxy_chain" IN_LIST solaris_enabled_modules AND TARGET solaris_runtime_proxy_tests AND
       DEFINED solaris_xray_peer AND DEFINED solaris_peer AND "proxy_inbound" IN_LIST solaris_enabled_modules AND
       SOLARIS_ENABLE_SOCKS5 AND "shadowsocks" IN_LIST solaris_enabled_modules AND
       "trojan" IN_LIST solaris_enabled_modules AND "vless" IN_LIST solaris_enabled_modules AND
       "anytls" IN_LIST solaris_enabled_modules AND
       "group_select" IN_LIST solaris_enabled_modules AND "group_url_test" IN_LIST solaris_enabled_modules AND
       "probe" IN_LIST solaris_enabled_modules)
        add_executable(solaris_runtime_chain_tests tests/sdk/runtime_chain.c)
        solaris_configure_target(solaris_runtime_chain_tests)
        target_link_libraries(solaris_runtime_chain_tests PRIVATE Solaris::core)
        add_test(NAME runtime_chain_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/config/runtime_chain.py" --client "$<TARGET_FILE:solaris_runtime_chain_tests>"
            --peer "${solaris_peer}" --peer-version "${solaris_peer_version}"
            --xray "${solaris_xray_peer}" --xray-version "${solaris_xray_version}")
        set_tests_properties(runtime_chain_contract PROPERTIES TIMEOUT 300 LABELS "interop;M6-02")
    endif()
    if("tls" IN_LIST solaris_enabled_modules AND "http_probe" IN_LIST solaris_enabled_modules AND
       solaris_outbound_count GREATER 0)
        add_executable(solaris_proxy_probe_tests tests/contracts/flow/proxy_probe.c)
        solaris_configure_target(solaris_proxy_probe_tests)
        target_include_directories(solaris_proxy_probe_tests PRIVATE src tests)
        target_link_libraries(solaris_proxy_probe_tests PRIVATE solaris_test_core)
        set(solaris_probe_peers)
        if(DEFINED solaris_peer)
            list(APPEND solaris_probe_peers --peer "${solaris_peer}" --version "${solaris_peer_version}")
        endif()
        if(DEFINED solaris_xray_peer)
            list(APPEND solaris_probe_peers --xray "${solaris_xray_peer}" --xray-version "${solaris_xray_version}")
        endif()
        add_test(NAME proxy_probe_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/flow/probe_peers.py" "$<TARGET_FILE:solaris_proxy_probe_tests>"
            ${solaris_probe_peers} --types ${solaris_enabled_modules})
        set_tests_properties(proxy_probe_contract PROPERTIES TIMEOUT 120)
    endif()
    if(NOT BUILD_SHARED_LIBS AND NOT MSVC)
        add_test(NAME module_symbols COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/scripts/verify/modules.py"
            --library "$<TARGET_FILE:solaris_core>" --manifest "${PROJECT_SOURCE_DIR}/modules/builtin.json"
            --archive --nm "${CMAKE_NM}" --enabled ${solaris_enabled_modules})
    endif()
    if(NOT MSVC)
        add_test(NAME module_linked_symbols COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/scripts/verify/modules.py"
            --library "$<TARGET_FILE:solaris_module_tests>" --manifest "${PROJECT_SOURCE_DIR}/modules/builtin.json"
            --nm "${CMAKE_NM}" --enabled ${solaris_enabled_modules})
    endif()

    if("direct" IN_LIST solaris_enabled_modules AND "block" IN_LIST solaris_enabled_modules)
    add_executable(solaris_io_tests tests/contracts/io/channel.c)
    solaris_configure_target(solaris_io_tests)
    target_include_directories(solaris_io_tests PRIVATE src tests)
    target_link_libraries(solaris_io_tests PRIVATE solaris_test_core)
    add_test(NAME io_contract COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/tests/support/io/peers.py" "$<TARGET_FILE:solaris_io_tests>")
    set_tests_properties(io_contract PROPERTIES TIMEOUT 45)
    endif()
    if("direct" IN_LIST solaris_enabled_modules)
        add_executable(solaris_udp_association_tests tests/contracts/flow/udp/association.c)
        solaris_configure_target(solaris_udp_association_tests)
        target_include_directories(solaris_udp_association_tests PRIVATE src tests)
        target_link_libraries(solaris_udp_association_tests PRIVATE solaris_test_core)
        add_test(NAME udp_association_contract COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/tests/support/flow/udp_peers.py" "$<TARGET_FILE:solaris_udp_association_tests>")
        set_tests_properties(udp_association_contract PROPERTIES TIMEOUT 45)
    endif()

    if(BUILD_SHARED_LIBS)
        set(solaris_export_reader --nm "${CMAKE_NM}")
        if(WIN32)
            # lld-link has no /dump mode; dumpbin ships with every MSVC toolset.
            get_filename_component(solaris_linker_dir "${CMAKE_LINKER}" DIRECTORY)
            find_program(SOLARIS_DUMPBIN NAMES dumpbin HINTS "${solaris_linker_dir}" REQUIRED)
            set(solaris_export_reader --dumpbin "${SOLARIS_DUMPBIN}")
        endif()
        add_test(NAME sdk_exports COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/scripts/verify/exports.py"
            --library "$<TARGET_FILE:solaris_core>"
            --expected "${PROJECT_BINARY_DIR}/generated/exports.txt"
            ${solaris_export_reader})
        if(UNIX)
            # A run-time loading host: headers only, no link against the SDK.
            add_executable(solaris_dlopen_sdk_tests tests/sdk/dlopen.c)
            solaris_configure_target(solaris_dlopen_sdk_tests)
            target_include_directories(solaris_dlopen_sdk_tests PRIVATE include "${PROJECT_BINARY_DIR}/generated")
            target_link_libraries(solaris_dlopen_sdk_tests PRIVATE ${CMAKE_DL_LIBS})
            add_dependencies(solaris_dlopen_sdk_tests solaris_core)
            add_test(NAME dlopen_sdk_contract COMMAND solaris_dlopen_sdk_tests "$<TARGET_FILE:solaris_core>")
            set_tests_properties(dlopen_sdk_contract PROPERTIES TIMEOUT 30)
        endif()
    endif()
    # Any change to a public declaration must bump SOLARIS_ABI_VERSION.
    add_test(NAME abi_version_contract COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/scripts/verify/abi.py" --project "${PROJECT_SOURCE_DIR}")
    set(solaris_consumer_extra)
    if(TEST dns_listener_contract)
        list(APPEND solaris_consumer_extra --dns-listener)
    endif()
    if(SOLARIS_ENABLE_PROXY_INBOUND AND SOLARIS_ENABLE_DIRECT AND SOLARIS_ENABLE_BLOCK)
        list(APPEND solaris_consumer_extra --runtime-proxy)
    endif()
    if(TEST runtime_protocol_contract OR TEST runtime_advanced_contract)
        list(APPEND solaris_consumer_extra --peer "${solaris_peer}" --peer-version "${solaris_peer_version}")
    endif()
    if(TEST runtime_protocol_contract)
        list(APPEND solaris_consumer_extra --runtime-protocols)
    endif()
    if(TEST runtime_advanced_contract)
        list(APPEND solaris_consumer_extra --runtime-advanced --xray "${solaris_xray_peer}" --xray-version "${solaris_xray_version}"
            --vless-control "${solaris_vless_control}" --encryption-control "${solaris_encryption_control}")
    endif()
    add_test(NAME installed_consumer COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/scripts/verify/install.py"
        --build "${PROJECT_BINARY_DIR}" --source "${PROJECT_SOURCE_DIR}/tests/consumer"
        --config "$<CONFIG>" --cmake "${CMAKE_COMMAND}" --compiler "${CMAKE_C_COMPILER}" ${solaris_consumer_extra})
    set_tests_properties(installed_consumer PROPERTIES TIMEOUT 600 RUN_SERIAL TRUE)
    include(cmake/SolarisAcceptance.cmake)
endif()

if(SOLARIS_BUILD_FUZZERS)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang" OR CMAKE_CROSSCOMPILING OR SOLARIS_SANITIZER STREQUAL "thread")
        message(FATAL_ERROR "Fuzz targets require a native Clang toolchain with libFuzzer and no ThreadSanitizer")
    endif()
    add_library(solaris_fuzz_core STATIC ${SOLARIS_SOURCES})
    solaris_configure_target(solaris_fuzz_core)
    target_include_directories(solaris_fuzz_core PUBLIC include PRIVATE src "${PROJECT_BINARY_DIR}/generated")
    target_compile_options(solaris_fuzz_core PRIVATE -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
    set(solaris_fuzz_libraries ${SOLARIS_PRIVATE_LIBRARIES})
    if(TARGET solaris_llhttp)
        get_target_property(solaris_llhttp_sources solaris_llhttp SOURCES)
        add_library(solaris_fuzz_llhttp STATIC ${solaris_llhttp_sources})
        target_include_directories(solaris_fuzz_llhttp PUBLIC
            "${solaris_llhttp_include_dir}" "${PROJECT_SOURCE_DIR}/third_party/llhttp")
        target_compile_options(solaris_fuzz_llhttp PRIVATE
            -include "${PROJECT_SOURCE_DIR}/third_party/llhttp/solaris_llhttp_symbols.h"
            -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
        list(REMOVE_ITEM solaris_fuzz_libraries solaris_llhttp)
        list(APPEND solaris_fuzz_libraries solaris_fuzz_llhttp)
    endif()
    target_link_libraries(solaris_fuzz_core PUBLIC ${solaris_fuzz_libraries} ${SOLARIS_SYSTEM_LIBRARIES})
    add_executable(solaris_parser_fuzz tests/fuzz/parsers.c)
    solaris_configure_target(solaris_parser_fuzz)
    target_include_directories(solaris_parser_fuzz PRIVATE src "${PROJECT_BINARY_DIR}/generated")
    target_compile_options(solaris_parser_fuzz PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(solaris_parser_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_libraries(solaris_parser_fuzz PRIVATE solaris_fuzz_core)
    add_executable(solaris_config_fuzz tests/fuzz/config.c)
    solaris_configure_target(solaris_config_fuzz)
    target_compile_options(solaris_config_fuzz PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(solaris_config_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_libraries(solaris_config_fuzz PRIVATE solaris_fuzz_core)
endif()

install(TARGETS solaris_core EXPORT SolarisTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
if(solaris_prelink_static)
    solaris_prelink_install(solaris_core ${SOLARIS_PRIVATE_LIBRARIES})
elseif(NOT BUILD_SHARED_LIBS)
    install(TARGETS ${SOLARIS_PRIVATE_LIBRARIES} EXPORT SolarisTargets ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()
install(EXPORT SolarisTargets NAMESPACE Solaris:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Solaris)
install(FILES ${SOLARIS_PUBLIC_HEADERS} DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/solaris)
configure_package_config_file(cmake/SolarisConfig.cmake.in
    "${PROJECT_BINARY_DIR}/SolarisConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Solaris)
write_basic_package_version_file("${PROJECT_BINARY_DIR}/SolarisConfigVersion.cmake"
    VERSION ${PROJECT_VERSION} COMPATIBILITY ExactVersion)
install(FILES "${PROJECT_BINARY_DIR}/SolarisConfig.cmake"
    "${PROJECT_BINARY_DIR}/SolarisConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Solaris)
install(FILES "${solaris_uv_SOURCE_DIR}/LICENSE" "${solaris_uv_SOURCE_DIR}/LICENSE-extra"
    DESTINATION ${CMAKE_INSTALL_DATADIR}/Solaris/licenses/libuv)
if("boringssl" IN_LIST SOLARIS_DEPENDENCIES)
    install(FILES "${solaris_bssl_SOURCE_DIR}/LICENSE"
        DESTINATION ${CMAKE_INSTALL_DATADIR}/Solaris/licenses/boringssl)
endif()
if(TARGET solaris_brotli)
    install(FILES "${solaris_brotli_SOURCE_DIR}/LICENSE"
        DESTINATION ${CMAKE_INSTALL_DATADIR}/Solaris/licenses/brotli)
endif()
install(FILES THIRD_PARTY_NOTICES.md dependencies/lock.json
    DESTINATION ${CMAKE_INSTALL_DATADIR}/Solaris)
install(FILES examples/config_host.c examples/config_host.conf examples/config_host_reload.conf
    examples/config_host/CMakeLists.txt examples/config_host/README.md
    DESTINATION ${CMAKE_INSTALL_DATADIR}/Solaris/examples/config-host)

if("lwip" IN_LIST SOLARIS_DEPENDENCIES)
    install(FILES "${solaris_lwip_SOURCE_DIR}/COPYING"
        DESTINATION ${CMAKE_INSTALL_DATADIR}/Solaris/licenses/lwip)
endif()

if("blake3" IN_LIST SOLARIS_DEPENDENCIES)
    install(FILES third_party/blake3/LICENSE_A2 third_party/blake3/LICENSE_CC0
        DESTINATION ${CMAKE_INSTALL_DATADIR}/Solaris/licenses/blake3)
endif()

if(TARGET solaris_nghttp2)
    install(FILES "${solaris_nghttp2_SOURCE_DIR}/COPYING"
        DESTINATION "${CMAKE_INSTALL_DATADIR}/Solaris/licenses/nghttp2")
endif()

if(TARGET solaris_llhttp)
    install(FILES "${solaris_llhttp_SOURCE_DIR}/LICENSE-MIT" DESTINATION "${CMAKE_INSTALL_DATADIR}/Solaris/licenses/llhttp")
endif()
