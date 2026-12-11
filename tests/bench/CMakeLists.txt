add_executable(solaris_bench_host host.c)
solaris_configure_target(solaris_bench_host)
target_link_libraries(solaris_bench_host PRIVATE Solaris::core ${CMAKE_DL_LIBS})

# The isolated experiments compile the actual units under test, without
# adding hooks to the production library or requiring the full test build.
add_executable(solaris_bench_experiments experiments.c
    ${PROJECT_SOURCE_DIR}/src/runtime/memory/buffer.c
    ${PROJECT_SOURCE_DIR}/src/runtime/services/services.c
    ${PROJECT_SOURCE_DIR}/src/codec/ip/packet.c)
solaris_configure_target(solaris_bench_experiments)
target_include_directories(solaris_bench_experiments PRIVATE ${PROJECT_SOURCE_DIR}/src ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(solaris_bench_experiments PRIVATE uv_a)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(solaris_bench_experiments PRIVATE _GNU_SOURCE)
endif()

if(APPLE)
    target_compile_definitions(solaris_bench_host PRIVATE _DARWIN_C_SOURCE)
endif()

if(APPLE AND SOLARIS_SANITIZER STREQUAL "none")
    add_library(solaris_bench_counts SHARED counts_darwin.c)
    solaris_configure_target(solaris_bench_counts)
endif()
