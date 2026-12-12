include(FetchContent)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${PROJECT_SOURCE_DIR}/dependencies/lock.json")
file(READ "${PROJECT_SOURCE_DIR}/dependencies/lock.json" solaris_dependency_lock)
foreach(dependency IN LISTS SOLARIS_DEPENDENCIES)
    if(NOT dependency MATCHES "^(libuv|boringssl|blake3|lwip|llhttp|nghttp2)$")
        message(FATAL_ERROR "No build recipe for declared dependency: ${dependency}")
    endif()
endforeach()
string(JSON solaris_uv_url GET "${solaris_dependency_lock}" libuv url)
string(JSON solaris_uv_hash GET "${solaris_dependency_lock}" libuv sha256)

# Populate separately so vendor install rules do not become part of our SDK.
FetchContent_Declare(solaris_uv
    URL "${solaris_uv_url}"
    URL_HASH "SHA256=${solaris_uv_hash}"
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    SOURCE_SUBDIR solaris-populate-only)
FetchContent_MakeAvailable(solaris_uv)
set(LIBUV_BUILD_SHARED OFF CACHE BOOL "" FORCE)
set(LIBUV_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(LIBUV_BUILD_BENCH OFF CACHE BOOL "" FORCE)
set(ENABLE_CLANG_TIDY OFF CACHE BOOL "" FORCE)
function(solaris_add_private_libuv)
    # libuv's alias selection also consults BUILD_SHARED_LIBS. Keep its static
    # choice scoped to this dependency without changing the Solaris library.
    set(BUILD_SHARED_LIBS OFF)
    add_subdirectory("${solaris_uv_SOURCE_DIR}" "${solaris_uv_BINARY_DIR}" EXCLUDE_FROM_ALL)
endfunction()
solaris_add_private_libuv()
set_target_properties(uv_a PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    OUTPUT_NAME solaris_uv
    EXPORT_NAME private_uv)
if(ANDROID)
    target_compile_definitions(uv_a PRIVATE LLONG_MAX=__LONG_LONG_MAX__)
endif()

set(SOLARIS_PRIVATE_LIBRARIES uv_a)
set(SOLARIS_PACKAGE_NEEDS_THREADS OFF)
if("llhttp" IN_LIST SOLARIS_DEPENDENCIES)
    string(JSON solaris_llhttp_url GET "${solaris_dependency_lock}" llhttp url)
    string(JSON solaris_llhttp_hash GET "${solaris_dependency_lock}" llhttp sha256)
    FetchContent_Declare(solaris_llhttp URL "${solaris_llhttp_url}"
        URL_HASH "SHA256=${solaris_llhttp_hash}" DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        SOURCE_SUBDIR solaris-populate-only)
    FetchContent_MakeAvailable(solaris_llhttp)
    # llhttp 9.4.3 unconditionally marks its Windows API dllexport, even when
    # linked from a private static archive. Remove only that annotation in a
    # checked build copy so the Solaris DLL's explicit export list stays exact.
    string(JSON solaris_llhttp_header_hash GET "${solaris_dependency_lock}" llhttp header_sha256)
    file(SHA256 "${solaris_llhttp_SOURCE_DIR}/include/llhttp.h" solaris_llhttp_actual_header_hash)
    if(NOT solaris_llhttp_actual_header_hash STREQUAL solaris_llhttp_header_hash)
        message(FATAL_ERROR "Pinned llhttp header changed before private export adaptation")
    endif()
    file(READ "${solaris_llhttp_SOURCE_DIR}/include/llhttp.h" solaris_llhttp_header)
    string(REPLACE "#define LLHTTP_EXPORT __declspec(dllexport)" "#define LLHTTP_EXPORT"
        solaris_llhttp_private_header "${solaris_llhttp_header}")
    if(solaris_llhttp_private_header STREQUAL solaris_llhttp_header)
        message(FATAL_ERROR "Pinned llhttp Windows export annotation was not found")
    endif()
    set(solaris_llhttp_include_dir "${PROJECT_BINARY_DIR}/private/llhttp/include")
    file(MAKE_DIRECTORY "${solaris_llhttp_include_dir}")
    file(WRITE "${solaris_llhttp_include_dir}/llhttp.h" "${solaris_llhttp_private_header}")
    add_library(solaris_llhttp STATIC "${solaris_llhttp_SOURCE_DIR}/src/llhttp.c"
        "${solaris_llhttp_SOURCE_DIR}/src/api.c" "${solaris_llhttp_SOURCE_DIR}/src/http.c")
    set_target_properties(solaris_llhttp PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON
        POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden EXPORT_NAME private_llhttp)
    target_include_directories(solaris_llhttp PUBLIC
        "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/third_party/llhttp>"
        "$<BUILD_INTERFACE:${solaris_llhttp_include_dir}>")
    if(MSVC)
        target_compile_options(solaris_llhttp PRIVATE "/FI${PROJECT_SOURCE_DIR}/third_party/llhttp/solaris_llhttp_symbols.h")
    else()
        target_compile_options(solaris_llhttp PRIVATE -include "${PROJECT_SOURCE_DIR}/third_party/llhttp/solaris_llhttp_symbols.h")
    endif()
    if(SOLARIS_SANITIZER STREQUAL "address")
        target_compile_options(solaris_llhttp PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    elseif(SOLARIS_SANITIZER STREQUAL "thread")
        target_compile_options(solaris_llhttp PRIVATE -fsanitize=thread -fno-omit-frame-pointer)
    endif()
    list(APPEND SOLARIS_PRIVATE_LIBRARIES solaris_llhttp)
endif()
if("nghttp2" IN_LIST SOLARIS_DEPENDENCIES)
    # Fetched only for builds with a registered HTTP/2 consumer. The release archive is
    # hash-pinned here; scripts/dependencies/nghttp2.py then verifies the library
    # tree, license and version against third_party/nghttp2/manifest.json before
    # generating the private-namespace header.
    string(JSON solaris_nghttp2_url GET "${solaris_dependency_lock}" nghttp2 url)
    string(JSON solaris_nghttp2_hash GET "${solaris_dependency_lock}" nghttp2 sha256)
    string(JSON solaris_nghttp2_version GET "${solaris_dependency_lock}" nghttp2 version)
    string(JSON solaris_nghttp2_revision GET "${solaris_dependency_lock}" nghttp2 revision)
    file(READ "${PROJECT_SOURCE_DIR}/third_party/nghttp2/manifest.json" solaris_nghttp2_manifest)
    foreach(field IN ITEMS version revision)
        string(JSON solaris_nghttp2_pinned GET "${solaris_nghttp2_manifest}" ${field})
        if(NOT solaris_nghttp2_pinned STREQUAL solaris_nghttp2_${field})
            message(FATAL_ERROR "nghttp2 ${field} differs between dependencies/lock.json and third_party/nghttp2/manifest.json")
        endif()
    endforeach()
    string(JSON solaris_nghttp2_pinned GET "${solaris_nghttp2_manifest}" archive_sha256)
    if(NOT solaris_nghttp2_pinned STREQUAL solaris_nghttp2_hash)
        message(FATAL_ERROR "nghttp2 archive checksum differs between dependencies/lock.json and third_party/nghttp2/manifest.json")
    endif()
    FetchContent_Declare(solaris_nghttp2
        URL "${solaris_nghttp2_url}" URL_HASH "SHA256=${solaris_nghttp2_hash}"
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE SOURCE_SUBDIR solaris-populate-only)
    FetchContent_MakeAvailable(solaris_nghttp2)
    include("${PROJECT_SOURCE_DIR}/cmake/SolarisHttp2.cmake")
    solaris_add_private_nghttp2("${solaris_nghttp2_SOURCE_DIR}")
    list(APPEND SOLARIS_PRIVATE_LIBRARIES solaris_nghttp2)
endif()
if("lwip" IN_LIST SOLARIS_DEPENDENCIES)
    string(JSON solaris_lwip_url GET "${solaris_dependency_lock}" lwip url)
    string(JSON solaris_lwip_hash GET "${solaris_dependency_lock}" lwip sha256)
    FetchContent_Declare(solaris_lwip
        URL "${solaris_lwip_url}" URL_HASH "SHA256=${solaris_lwip_hash}"
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE SOURCE_SUBDIR solaris-populate-only)
    FetchContent_MakeAvailable(solaris_lwip)
    set(solaris_lwip_files)
    foreach(file init inet_chksum ip mem memp netif pbuf stats sys tcp tcp_in tcp_out)
        list(APPEND solaris_lwip_files "${solaris_lwip_SOURCE_DIR}/src/core/${file}.c")
    endforeach()
    foreach(file ip4 ip4_addr icmp)
        list(APPEND solaris_lwip_files "${solaris_lwip_SOURCE_DIR}/src/core/ipv4/${file}.c")
    endforeach()
    foreach(file ip6 ip6_addr icmp6 nd6)
        list(APPEND solaris_lwip_files "${solaris_lwip_SOURCE_DIR}/src/core/ipv6/${file}.c")
    endforeach()
    add_library(solaris_lwip STATIC ${solaris_lwip_files})
    set_target_properties(solaris_lwip PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON
        POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden EXPORT_NAME private_lwip)
    target_include_directories(solaris_lwip PUBLIC
        "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/third_party/lwip>"
        "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src/stack/tun/lwip/port>"
        "$<BUILD_INTERFACE:${solaris_lwip_SOURCE_DIR}/src/include>"
        PRIVATE "${PROJECT_SOURCE_DIR}/src")
    if(SOLARIS_SANITIZER STREQUAL "address")
        target_compile_options(solaris_lwip PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    elseif(SOLARIS_SANITIZER STREQUAL "thread")
        target_compile_options(solaris_lwip PRIVATE -fsanitize=thread -fno-omit-frame-pointer)
    endif()
    list(APPEND SOLARIS_PRIVATE_LIBRARIES solaris_lwip)
endif()
if("boringssl" IN_LIST SOLARIS_DEPENDENCIES)
    enable_language(CXX)
    string(JSON solaris_bssl_url GET "${solaris_dependency_lock}" boringssl url)
    string(JSON solaris_bssl_hash GET "${solaris_dependency_lock}" boringssl sha256)
    FetchContent_Declare(solaris_bssl
        URL "${solaris_bssl_url}" URL_HASH "SHA256=${solaris_bssl_hash}"
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE SOURCE_SUBDIR solaris-populate-only)
    FetchContent_MakeAvailable(solaris_bssl)
    # Keep upstream immutable. Every configure verifies the pristine source,
    # ordered patch checksums, and the resulting build-local source tree.
    find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
    find_package(Git REQUIRED)
    file(GLOB solaris_bssl_patches CONFIGURE_DEPENDS
        "${PROJECT_SOURCE_DIR}/third_party/boringssl/patches/*.patch")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        ${solaris_bssl_patches} "${PROJECT_SOURCE_DIR}/scripts/dependencies/boringssl.py")
    set(solaris_bssl_pristine_SOURCE_DIR "${solaris_bssl_SOURCE_DIR}")
    set(solaris_bssl_SOURCE_DIR "${PROJECT_BINARY_DIR}/_deps/solaris_bssl-patched")
    execute_process(COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/scripts/dependencies/boringssl.py"
        --project "${PROJECT_SOURCE_DIR}" --source "${solaris_bssl_pristine_SOURCE_DIR}"
        --output "${solaris_bssl_SOURCE_DIR}"
        COMMAND_ERROR_IS_FATAL ANY)
    function(solaris_add_private_boringssl)
        set(BUILD_SHARED_LIBS OFF)
        set(BUILD_TESTING OFF)
        set(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT FALSE)
        set(CMAKE_POSITION_INDEPENDENT_CODE ON)
        # iOS makes every executable an app bundle, and BoringSSL's install
        # rule for its unused bssl tool has no BUNDLE destination, so configure
        # fails. Keep its executables plain, for BoringSSL only (this scope).
        set(CMAKE_MACOSX_BUNDLE OFF)
        set(BORINGSSL_PREFIX solaris_bssl)
        # The Visual Studio generator cannot build BoringSSL's NASM sources,
        # so it keeps the portable backend. clang-cl with Ninja and NASM (the
        # CI and release toolchain) and every other target retain assembly.
        if(CMAKE_GENERATOR MATCHES "Visual Studio")
            set(OPENSSL_NO_ASM ON)
        endif()
        # BoringSSL always builds with -Werror. Optimized GCC builds flag its
        # Keccak code with a known stringop-overflow false positive; keep that
        # one a warning, for BoringSSL only (this function's scope).
        if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
            string(APPEND CMAKE_C_FLAGS " -Wno-error=stringop-overflow")
            string(APPEND CMAKE_CXX_FLAGS " -Wno-error=stringop-overflow")
        endif()
        add_subdirectory("${solaris_bssl_SOURCE_DIR}" "${solaris_bssl_BINARY_DIR}" EXCLUDE_FROM_ALL)
    endfunction()
    solaris_add_private_boringssl()
    # The private handshake patch must be instrumented too, not only its
    # Solaris callers. Keep production builds and upstream crypto flags intact.
    if(SOLARIS_SANITIZER STREQUAL "address")
        target_compile_options(ssl PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    elseif(SOLARIS_SANITIZER STREQUAL "thread")
        target_compile_options(ssl PRIVATE -fsanitize=thread -fno-omit-frame-pointer)
    endif()
    set_target_properties(ssl PROPERTIES OUTPUT_NAME solaris_ssl EXPORT_NAME private_ssl)
    set_target_properties(crypto PROPERTIES OUTPUT_NAME solaris_crypto EXPORT_NAME private_crypto
        INTERFACE_INCLUDE_DIRECTORIES "$<BUILD_INTERFACE:${solaris_bssl_SOURCE_DIR}/include>")
    # This pinned upstream prefix table omits the out-of-line SSL_SESSION
    # destructor's struct tag. Rename it consistently in library and consumers
    # so a statically linked host can also embed an independent BoringSSL.
    target_compile_definitions(crypto PRIVATE ssl_session_st=solaris_bssl_ssl_session_st)
    target_compile_definitions(crypto INTERFACE
        "$<BUILD_INTERFACE:BORINGSSL_PREFIX=solaris_bssl>"
        "$<BUILD_INTERFACE:ssl_session_st=solaris_bssl_ssl_session_st>")
    # The C++ runtime that a C-only consumer of the installed static package
    # must link: it has no C++ compiler metadata to infer it from. Keep it
    # off crypto's link interface: the shared library already gets it from
    # the C++ driver, and an extra -lc++ is the NDK's linker script for
    # libc++_shared.so. On Android, name the configured STL instead.
    set(SOLARIS_PACKAGE_CXX_RUNTIME)
    if(ANDROID)
        if(ANDROID_STL STREQUAL "c++_shared")
            set(SOLARIS_PACKAGE_CXX_RUNTIME c++_shared)
        else()
            set(SOLARIS_PACKAGE_CXX_RUNTIME c++_static c++abi)
        endif()
    else()
        foreach(runtime IN LISTS CMAKE_CXX_IMPLICIT_LINK_LIBRARIES)
            if(runtime MATCHES "^(stdc\\+\\+|c\\+\\+|c\\+\\+abi)$")
                list(APPEND SOLARIS_PACKAGE_CXX_RUNTIME "${runtime}")
            endif()
        endforeach()
    endif()
    if("tls" IN_LIST solaris_enabled_modules)
        list(APPEND SOLARIS_PRIVATE_LIBRARIES ssl)
    endif()
    list(APPEND SOLARIS_PRIVATE_LIBRARIES crypto)
    # Imported targets created in the vendor subdirectory need not be visible
    # here, but the exported crypto link interface still references them.
    get_target_property(solaris_crypto_links crypto INTERFACE_LINK_LIBRARIES)
    if(solaris_crypto_links MATCHES "Threads::Threads")
        set(SOLARIS_PACKAGE_NEEDS_THREADS ON)
    endif()
endif()

if("blake3" IN_LIST SOLARIS_DEPENDENCIES)
    add_library(solaris_blake3 STATIC
        third_party/blake3/blake3.c third_party/blake3/blake3_dispatch.c third_party/blake3/blake3_portable.c)
    set_target_properties(solaris_blake3 PROPERTIES POSITION_INDEPENDENT_CODE ON
        C_VISIBILITY_PRESET hidden EXPORT_NAME private_blake3)
    target_include_directories(solaris_blake3 INTERFACE "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/third_party/blake3>")
    target_compile_definitions(solaris_blake3 PRIVATE BLAKE3_NO_SSE2 BLAKE3_NO_SSE41 BLAKE3_NO_AVX2 BLAKE3_NO_AVX512 BLAKE3_USE_NEON=0)
    foreach(symbol version hasher_init hasher_init_keyed hasher_init_derive_key hasher_init_derive_key_raw
        hasher_update hasher_finalize hasher_finalize_seek hasher_reset compress_in_place compress_xof xof_many
        hash_many simd_degree compress_in_place_portable compress_xof_portable hash_many_portable compress_subtree_wide)
        target_compile_definitions(solaris_blake3 PRIVATE "blake3_${symbol}=solaris_blake3_${symbol}")
        target_compile_definitions(solaris_blake3 INTERFACE "$<BUILD_INTERFACE:blake3_${symbol}=solaris_blake3_${symbol}>")
    endforeach()
    list(APPEND SOLARIS_PRIVATE_LIBRARIES solaris_blake3)
endif()

# Operating-system libraries of enabled modules. Linked like the private
# dependencies; a static package exports them as link-only requirements.
set(SOLARIS_SYSTEM_LIBRARIES)
if("tls_system_roots" IN_LIST solaris_enabled_modules)
    if(APPLE)
        list(APPEND SOLARIS_SYSTEM_LIBRARIES "-framework CoreFoundation" "-framework Security")
    elseif(WIN32)
        list(APPEND SOLARIS_SYSTEM_LIBRARIES crypt32)
    endif()
endif()
