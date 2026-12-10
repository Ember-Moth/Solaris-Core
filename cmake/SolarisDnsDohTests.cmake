# DoH client tests; included inside the SOLARIS_BUILD_TESTS block when dns_doh is enabled.
add_executable(solaris_dns_doh_tests tests/contracts/dns/doh.c)
solaris_configure_target(solaris_dns_doh_tests)
target_include_directories(solaris_dns_doh_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
target_link_libraries(solaris_dns_doh_tests PRIVATE solaris_test_core)

# Independent Go HTTP/2 fault-injection peer: own module, x/net frames/HPACK only.
find_program(GO_EXECUTABLE go REQUIRED)
set(solaris_doh_peer "${PROJECT_BINARY_DIR}/reference-tools/doh-peer${CMAKE_EXECUTABLE_SUFFIX}")
add_custom_command(OUTPUT "${solaris_doh_peer}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${PROJECT_BINARY_DIR}/reference-tools"
    COMMAND "${GO_EXECUTABLE}" build -mod=readonly -trimpath -o "${solaris_doh_peer}" .
    WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}/tests/support/dns/doh_peer"
    DEPENDS tests/support/dns/doh_peer/go.mod tests/support/dns/doh_peer/go.sum
        tests/support/dns/doh_peer/main.go VERBATIM)
add_custom_target(solaris_dns_doh_peer ALL DEPENDS "${solaris_doh_peer}")

add_test(NAME dns_doh_contract COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/tests/support/dns/doh.py" "$<TARGET_FILE:solaris_dns_doh_tests>"
    --peer "${solaris_doh_peer}")
set_tests_properties(dns_doh_contract PROPERTIES TIMEOUT 600 LABELS "m3;M3-D05;M3-D02;M3-L02;M3-L03")

# The private nghttp2 archive exposes only its generated namespace.
if(MSVC)
    find_program(solaris_nghttp2_nm NAMES llvm-nm HINTS "$ENV{ProgramFiles}/LLVM/bin" REQUIRED)
else()
    set(solaris_nghttp2_nm "${CMAKE_NM}")
endif()
add_test(NAME nghttp2_private_symbols COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/scripts/verify/private_symbols.py"
    --nm "${solaris_nghttp2_nm}" "$<TARGET_FILE:solaris_nghttp2>" --prefix solaris_private_nghttp2)
set_tests_properties(nghttp2_private_symbols PROPERTIES TIMEOUT 60 LABELS "m3;M3-D05")

# Coverage-guided target for the hand-written text/base64url/aging helpers. The
# instrumented library and its flags are defined by the root fuzz block, which
# is evaluated after this include; the target name resolves at generate time.
if(SOLARIS_BUILD_FUZZERS)
    add_executable(solaris_doh_fuzz tests/fuzz/doh.c)
    solaris_configure_target(solaris_doh_fuzz)
    target_include_directories(solaris_doh_fuzz PRIVATE src "${PROJECT_BINARY_DIR}/generated")
    target_compile_options(solaris_doh_fuzz PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(solaris_doh_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_libraries(solaris_doh_fuzz PRIVATE solaris_fuzz_core)
endif()
