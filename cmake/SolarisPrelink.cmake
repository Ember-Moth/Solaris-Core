# A static package other than Windows ships one relocatable object: Solaris
# and its private libraries prelinked, with only the public API still global.
# A host can then link its own libuv, BoringSSL, lwIP, ... beside it, and the
# archive has no duplicate member names. The build tree keeps the ordinary
# archives; `cmake --install` replaces the installed one, and `--strip` also
# drops its debug information. Windows keeps separate .lib files.

# Link the private libraries in the build tree only. The installed target
# instead carries what they need from the system, plus the C++ runtime.
function(solaris_prelink_link_interface target)
    set(system)
    foreach(library IN LISTS ARGN)
        target_link_libraries(${target} PRIVATE "$<BUILD_INTERFACE:${library}>")
        get_target_property(links ${library} INTERFACE_LINK_LIBRARIES)
        foreach(link IN LISTS links)
            string(REGEX REPLACE "^\\$<LINK_ONLY:(.+)>$" "\\1" link "${link}")
            if(link AND NOT link IN_LIST ARGN)
                list(APPEND system "${link}")
            endif()
        endforeach()
    endforeach()
    list(APPEND system ${SOLARIS_PACKAGE_CXX_RUNTIME})
    list(REMOVE_DUPLICATES system)
    foreach(link IN LISTS system)
        target_link_libraries(${target} INTERFACE "$<INSTALL_INTERFACE:${link}>")
    endforeach()
endfunction()

# Register the install step. Call it after install(TARGETS ${target}).
function(solaris_prelink_install target)
    if(APPLE)
        set(arch "${CMAKE_OSX_ARCHITECTURES}")
        if(NOT arch)
            set(arch "${CMAKE_SYSTEM_PROCESSOR}")
        endif()
        list(LENGTH arch count)
        if(NOT count EQUAL 1)
            message(FATAL_ERROR "A static Solaris package holds one architecture; "
                "build one per architecture and combine them with lipo or an XCFramework")
        endif()
        # The compiler driver passes ld -platform_version for this SDK and
        # deployment target; ld-prime refuses -r without it.
        set(driver "\"${CMAKE_C_COMPILER}\" -arch ${arch}")
        if(_CMAKE_OSX_SYSROOT_PATH)
            string(APPEND driver " -isysroot \"${_CMAKE_OSX_SYSROOT_PATH}\"")
        endif()
        if(CMAKE_OSX_DEPLOYMENT_TARGET AND CMAKE_C_OSX_DEPLOYMENT_TARGET_FLAG)
            string(APPEND driver " \"${CMAKE_C_OSX_DEPLOYMENT_TARGET_FLAG}${CMAKE_OSX_DEPLOYMENT_TARGET}\"")
        endif()
        set(format "EXPORTS \"${PROJECT_BINARY_DIR}/generated/solaris.exports\" DRIVER ${driver}")
    else()
        if(NOT CMAKE_OBJCOPY)
            message(FATAL_ERROR "Prelinking the static package needs objcopy")
        endif()
        set(format "EXPORTS \"${PROJECT_BINARY_DIR}/generated/exports.txt\" OBJCOPY \"${CMAKE_OBJCOPY}\"")
    endif()
    if(NOT CMAKE_LINKER)
        message(FATAL_ERROR "Prelinking the static package needs the linker")
    endif()
    set(archives "\"$<TARGET_FILE:${target}>\"")
    foreach(library IN LISTS ARGN)
        string(APPEND archives " \"$<TARGET_FILE:${library}>\"")
    endforeach()
    string(CONFIGURE [[
include("@CMAKE_CURRENT_FUNCTION_LIST_FILE@")
solaris_prelink(
    OUTPUT "$ENV{DESTDIR}${CMAKE_INSTALL_PREFIX}/@CMAKE_INSTALL_LIBDIR@/$<TARGET_FILE_NAME:@target@>"
    WORK "@PROJECT_BINARY_DIR@/prelink" @format@
    LINKER "@CMAKE_LINKER@" AR "@CMAKE_AR@" RANLIB "@CMAKE_RANLIB@"
    ARCHIVES @archives@)
]] code @ONLY)
    install(CODE "${code}")
endfunction()

# Install time: the first archive is linked whole, the others only for what it
# references, as in the shared library. Apple gives DRIVER, ELF gives OBJCOPY.
function(solaris_prelink)
    cmake_parse_arguments(PARSE_ARGV 0 arg "" "OUTPUT;WORK;EXPORTS;LINKER;OBJCOPY;AR;RANLIB" "DRIVER;ARCHIVES")
    list(POP_FRONT arg_ARCHIVES core)
    set(object "${arg_WORK}/solaris.o")
    file(REMOVE_RECURSE "${arg_WORK}")
    file(MAKE_DIRECTORY "${arg_WORK}")
    if(arg_DRIVER)
        # ld64 rescans archives on its own. Under -r it makes every global
        # missing from the list a local symbol; -S leaves out DWARF.
        set(debug)
        if(CMAKE_INSTALL_DO_STRIP)
            set(debug -Wl,-S)
        endif()
        execute_process(COMMAND ${arg_DRIVER} -r -nostdlib ${debug}
            "-Wl,-exported_symbols_list,${arg_EXPORTS}" -o "${object}" "-Wl,-force_load,${core}" ${arg_ARCHIVES}
            COMMAND_ERROR_IS_FATAL ANY)
    else()
        # Resolve COMDAT groups (C++ inline code) here: once their symbols are
        # local, a host's copy of a group could discard sections still in use.
        execute_process(COMMAND "${arg_LINKER}" -r --force-group-allocation -o "${object}"
            --whole-archive "${core}" --no-whole-archive --start-group ${arg_ARCHIVES} --end-group
            COMMAND_ERROR_IS_FATAL ANY)
        set(debug)
        if(CMAKE_INSTALL_DO_STRIP)
            set(debug --strip-debug)
        endif()
        # Clang's address-significance table indexes the symbol table that
        # this rewrites; without it, a host's ICF just stays conservative.
        execute_process(COMMAND "${arg_OBJCOPY}" ${debug} --remove-section=.llvm_addrsig
            "--keep-global-symbols=${arg_EXPORTS}" "${object}"
            COMMAND_ERROR_IS_FATAL ANY)
    endif()
    file(REMOVE "${arg_OUTPUT}")
    execute_process(COMMAND "${arg_AR}" qc "${arg_OUTPUT}" "${object}" COMMAND_ERROR_IS_FATAL ANY)
    execute_process(COMMAND "${arg_RANLIB}" "${arg_OUTPUT}" COMMAND_ERROR_IS_FATAL ANY)
    message(STATUS "Prelinked: ${arg_OUTPUT}")
endfunction()
