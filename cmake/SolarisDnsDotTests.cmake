# DoT client tests; included inside the SOLARIS_BUILD_TESTS block when dns_dot is enabled.
add_executable(solaris_dns_dot_tests tests/contracts/dns/dot.c)
solaris_configure_target(solaris_dns_dot_tests)
target_include_directories(solaris_dns_dot_tests PRIVATE src tests "${PROJECT_BINARY_DIR}/generated")
target_link_libraries(solaris_dns_dot_tests PRIVATE solaris_test_core)
add_test(NAME dns_dot_contract COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/tests/support/dns/dot_client.py" "$<TARGET_FILE:solaris_dns_dot_tests>")
set_tests_properties(dns_dot_contract PROPERTIES TIMEOUT 600 LABELS "m3;M3-D05;M3-D02;M3-L02;M3-L03")
