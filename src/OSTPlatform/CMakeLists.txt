# ---------------------------------------------------------------------------
# OSTPlatform — internal static library that owns the OS-specific backends.
#
# Windows-only: the public OSTPlatform include headers stay OS-agnostic, but
# every backend implemented here is Win32 (WinHttp / BCrypt / Detours).
# The top-level CMakeLists returns early on non-Windows, so this file only ever
# runs on WIN32 and needs no platform guard of its own.
#
# Public headers must NOT expose Win32, WinHttp,
# registry, BCrypt, or remote-process primitives — those stay behind this library.
# ---------------------------------------------------------------------------
if(WIN32)
    include(Detours)
endif()

add_library(OSTPlatform STATIC
    # Platform-agnostic
    Encoding.cpp
    Numbers.cpp
    Log.cpp
)

if(WIN32)
    target_sources(OSTPlatform PRIVATE
        # Windows backends
        Windows/Dialog.cpp
        Windows/Detour.cpp
        Windows/DirectoryWatch.cpp
        Windows/DynamicLibrary.cpp
        Windows/Hash.cpp
        Windows/Http.cpp
        Windows/Memory.cpp
        Windows/ByteSearch.cpp
        Windows/PE.cpp
        Windows/Process.cpp
        Windows/RemoteProcess.cpp
        Windows/SteamCredentialStore.cpp
        Windows/Thread.cpp
        Windows/Trap.cpp
    )
    target_link_libraries(OSTPlatform PRIVATE
        winhttp
        Bcrypt
        detours
    )
elseif(UNIX AND NOT APPLE)
    # HexorTeam Linux Port — Original Linux backends by HexorTeam.
    target_sources(OSTPlatform PRIVATE
        Linux/Dialog.cpp
        Linux/Detour.cpp
        Linux/DirectoryWatch.cpp
        Linux/DynamicLibrary.cpp
        Linux/Hash.cpp
        Linux/Http.cpp
        Linux/Memory.cpp
        Linux/ByteSearch.cpp
        Linux/PE.cpp
        Linux/Process.cpp
        Linux/RemoteProcess.cpp
        Linux/SteamCredentialStore.cpp
        Linux/Thread.cpp
        Linux/Trap.cpp
    )
    target_link_libraries(OSTPlatform PRIVATE
        dl
        pthread
    )
endif()

target_include_directories(OSTPlatform
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/..   # src/ — for cross-module private headers
)

# Logging is compiled in only for Debug; Release reduces OSTP_LOG_* to no-ops.
target_compile_definitions(OSTPlatform PRIVATE
    $<$<CONFIG:Debug>:OPENSTEAMTOOL_LOGGING_ENABLED>
)
