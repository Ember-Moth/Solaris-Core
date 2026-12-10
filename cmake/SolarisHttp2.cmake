# Called only after the parent recipe has acquired the pinned release source.
# No upstream applications, networking wrappers, install rules or shared library.
function(solaris_add_private_nghttp2 source)
    if(TARGET solaris_nghttp2)
        return()
    endif()
    find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
    set(generated "${PROJECT_BINARY_DIR}/private/nghttp2")
    execute_process(COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/scripts/dependencies/nghttp2.py"
        --project "${PROJECT_SOURCE_DIR}" --source "${source}" --output "${generated}"
        COMMAND_ERROR_IS_FATAL ANY)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        "${PROJECT_SOURCE_DIR}/scripts/dependencies/nghttp2.py"
        "${PROJECT_SOURCE_DIR}/third_party/nghttp2/manifest.json")
    set(names nghttp2_pq nghttp2_map nghttp2_queue nghttp2_frame nghttp2_buf
        nghttp2_stream nghttp2_outbound_item nghttp2_session nghttp2_submit
        nghttp2_helper nghttp2_alpn nghttp2_hd nghttp2_hd_huffman nghttp2_hd_huffman_data
        nghttp2_version nghttp2_priority_spec nghttp2_option nghttp2_callbacks
        nghttp2_mem nghttp2_http nghttp2_rcbuf nghttp2_extpri nghttp2_ratelim
        nghttp2_time nghttp2_debug sfparse)
    set(sources)
    foreach(name IN LISTS names)
        list(APPEND sources "${source}/lib/${name}.c")
    endforeach()
    add_library(solaris_nghttp2 STATIC ${sources})
    set_target_properties(solaris_nghttp2 PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON
        POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden
        OUTPUT_NAME solaris_nghttp2 EXPORT_NAME private_nghttp2)
    target_include_directories(solaris_nghttp2 PUBLIC
        "$<BUILD_INTERFACE:${source}/lib/includes>" "$<BUILD_INTERFACE:${source}/lib>")
    target_compile_definitions(solaris_nghttp2 PUBLIC "$<BUILD_INTERFACE:NGHTTP2_STATICLIB>")
    if(WIN32)
        target_compile_definitions(solaris_nghttp2 PRIVATE WIN32 HAVE_WINDOWS_H=1 HAVE_GETTICKCOUNT64=1)
    else()
        target_compile_definitions(solaris_nghttp2 PRIVATE HAVE_ARPA_INET_H=1 HAVE_NETINET_IN_H=1
            HAVE_UNISTD_H=1 HAVE_CLOCK_GETTIME=1 HAVE_DECL_CLOCK_MONOTONIC=1 _POSIX_C_SOURCE=200809L)
    endif()
    if(MSVC)
        target_compile_options(solaris_nghttp2 PUBLIC "$<BUILD_INTERFACE:/FI${generated}/solaris_nghttp2_symbols.h>")
    else()
        target_compile_options(solaris_nghttp2 PUBLIC "$<BUILD_INTERFACE:SHELL:-include \"${generated}/solaris_nghttp2_symbols.h\">")
    endif()
    if(SOLARIS_SANITIZER STREQUAL "address")
        target_compile_options(solaris_nghttp2 PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    elseif(SOLARIS_SANITIZER STREQUAL "thread")
        target_compile_options(solaris_nghttp2 PRIVATE -fsanitize=thread -fno-omit-frame-pointer)
    endif()
endfunction()
