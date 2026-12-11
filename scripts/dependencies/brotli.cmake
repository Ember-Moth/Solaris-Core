# Build only the certificate decoder and its common support. Do not import
# upstream targets, tools or install rules into the Solaris SDK.
string(JSON solaris_brotli_url GET "${solaris_dependency_lock}" brotli url)
string(JSON solaris_brotli_hash GET "${solaris_dependency_lock}" brotli sha256)
FetchContent_Declare(solaris_brotli
    URL "${solaris_brotli_url}" URL_HASH "SHA256=${solaris_brotli_hash}"
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE SOURCE_SUBDIR solaris-populate-only)
FetchContent_MakeAvailable(solaris_brotli)
set(solaris_brotli_sources)
foreach(source IN ITEMS common/constants common/context common/dictionary common/platform
    common/shared_dictionary common/transform dec/bit_reader dec/decode dec/huffman
    dec/prefix dec/state dec/static_init)
    list(APPEND solaris_brotli_sources "${solaris_brotli_SOURCE_DIR}/c/${source}.c")
endforeach()
add_library(solaris_brotli STATIC ${solaris_brotli_sources})
set_target_properties(solaris_brotli PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON
    POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden EXPORT_NAME private_brotli)
target_include_directories(solaris_brotli PUBLIC
    "$<BUILD_INTERFACE:${solaris_brotli_SOURCE_DIR}/c/include>")
# Include internal globals as well as the C API: a host linking Solaris
# statically may independently link any version of Brotli.
foreach(symbol IN ITEMS BrotliBuildCodeLengthsHuffmanTable BrotliBuildHuffmanTable
    BrotliBuildSimpleHuffmanTable BrotliDecoderAttachDictionary BrotliDecoderCreateInstance
    BrotliDecoderDecompress BrotliDecoderDecompressStream BrotliDecoderDestroyInstance
    BrotliDecoderEnsureStaticInit BrotliDecoderErrorString BrotliDecoderGetErrorCode
    BrotliDecoderHasMoreOutput BrotliDecoderHuffmanTreeGroupInit BrotliDecoderIsFinished
    BrotliDecoderIsUsed BrotliDecoderSetMetadataCallbacks BrotliDecoderSetParameter
    BrotliDecoderStateCleanup BrotliDecoderStateCleanupAfterMetablock BrotliDecoderStateInit
    BrotliDecoderStateMetablockBegin BrotliDecoderTakeOutput BrotliDecoderVersion
    BrotliDefaultAllocFunc BrotliDefaultFreeFunc BrotliGetDictionary BrotliGetTransforms
    BrotliInitBitReader BrotliSafeReadBits32Slow BrotliSetDictionaryData BrotliSharedDictionaryAttach
    BrotliSharedDictionaryCreateInstance BrotliSharedDictionaryDestroyInstance
    BrotliTransformDictionaryWord BrotliWarmupBitReader _kBrotliContextLookupTable
    _kBrotliPrefixCodeRanges kBrotliBitMask kCmdLut)
    target_compile_definitions(solaris_brotli PRIVATE "${symbol}=solaris_brotli_${symbol}")
endforeach()
target_compile_definitions(solaris_brotli INTERFACE
    "$<BUILD_INTERFACE:BrotliDecoderDecompress=solaris_brotli_BrotliDecoderDecompress>")
if(SOLARIS_SANITIZER STREQUAL "address")
    target_compile_options(solaris_brotli PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
elseif(SOLARIS_SANITIZER STREQUAL "thread")
    target_compile_options(solaris_brotli PRIVATE -fsanitize=thread -fno-omit-frame-pointer)
endif()
list(APPEND SOLARIS_PRIVATE_LIBRARIES solaris_brotli)
