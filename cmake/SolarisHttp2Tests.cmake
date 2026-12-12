# Internal HTTP/2 client, exercised over a raw peer and then over TLS.
add_executable(solaris_http2_tests tests/contracts/transport/http2.c)
solaris_configure_target(solaris_http2_tests)
target_include_directories(solaris_http2_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
target_link_libraries(solaris_http2_tests PRIVATE solaris_test_core)
add_test(NAME http2_client_batch_contract COMMAND solaris_http2_tests batch)
set_tests_properties(http2_client_batch_contract PROPERTIES TIMEOUT 15 LABELS "http2;transport")
add_test(NAME http2_client_h2c_contract COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/tests/support/transport/http2.py" "$<TARGET_FILE:solaris_http2_tests>")
set_tests_properties(http2_client_h2c_contract PROPERTIES TIMEOUT 30 LABELS "http2;transport")
add_test(NAME http2_client_keepalive_contract COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/tests/support/transport/http2.py" "$<TARGET_FILE:solaris_http2_tests>" --keepalive)
set_tests_properties(http2_client_keepalive_contract PROPERTIES TIMEOUT 30 LABELS "http2;transport")
if("tls" IN_LIST solaris_enabled_modules)
    add_test(NAME http2_client_tls_contract COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/tests/support/transport/http2.py" "$<TARGET_FILE:solaris_http2_tests>" --tls)
    set_tests_properties(http2_client_tls_contract PROPERTIES TIMEOUT 40 LABELS "http2;transport;wire")
endif()

# The shared private archive exposes only its generated namespace.
if(MSVC)
    find_program(solaris_nghttp2_nm NAMES llvm-nm HINTS "$ENV{ProgramFiles}/LLVM/bin" REQUIRED)
else()
    set(solaris_nghttp2_nm "${CMAKE_NM}")
endif()
add_test(NAME nghttp2_private_symbols COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/scripts/verify/private_symbols.py"
    --nm "${solaris_nghttp2_nm}" "$<TARGET_FILE:solaris_nghttp2>" --prefix solaris_private_nghttp2)
set_tests_properties(nghttp2_private_symbols PROPERTIES TIMEOUT 60 LABELS "m3;M3-D05;http2")
