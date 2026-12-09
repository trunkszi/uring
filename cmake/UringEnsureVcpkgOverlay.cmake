include_guard(GLOBAL)

if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR
    OR (DEFINED VCPKG_MANIFEST_MODE AND NOT VCPKG_MANIFEST_MODE))
  return()
endif()

set(_uring_overlay_default "$ENV{HOME}/.local/trunkszi-vcpkg")
if("${VCPKG_OVERLAY_PORTS}" STREQUAL "")
  cmake_path(CONVERT "$ENV{VCPKG_OVERLAY_PORTS}" TO_CMAKE_PATH_LIST VCPKG_OVERLAY_PORTS)
endif()
if("${VCPKG_OVERLAY_PORTS}" STREQUAL "")
  set(VCPKG_OVERLAY_PORTS "${_uring_overlay_default}")
endif()

if(NOT VCPKG_OVERLAY_PORTS STREQUAL _uring_overlay_default)
  foreach(overlay IN LISTS VCPKG_OVERLAY_PORTS)
    if(NOT IS_DIRECTORY "${overlay}")
      message(FATAL_ERROR "vcpkg overlay directory does not exist: ${overlay}")
    endif()
  endforeach()
  return()
endif()
if(IS_DIRECTORY "${_uring_overlay_default}")
  return()
endif()

function(_uring_clone_vcpkg_overlay destination)
  get_filename_component(parent "${destination}" DIRECTORY)
  file(MAKE_DIRECTORY "${parent}")
  file(LOCK "${parent}/.trunkszi-vcpkg.lock" GUARD FUNCTION TIMEOUT 180)
  if(IS_DIRECTORY "${destination}")
    return()
  endif()
  if(EXISTS "${destination}" OR IS_SYMLINK "${destination}")
    message(FATAL_ERROR "The default vcpkg overlay path is occupied: ${destination}")
  endif()

  find_program(_uring_overlay_git NAMES git REQUIRED)
  string(RANDOM LENGTH 16 ALPHABET 0123456789abcdef nonce)
  set(stage "${parent}/.trunkszi-vcpkg-clone-${nonce}")
  set(https "https://github.com/trunkszi/vcpkg.git")
  set(ssh_command "$ENV{GIT_SSH_COMMAND}")
  if(ssh_command STREQUAL "")
    set(ssh_command ssh)
  endif()
  foreach(source IN ITEMS "${https}" "git@github.com:trunkszi/vcpkg.git")
    execute_process(
      COMMAND "${CMAKE_COMMAND}" -E env GIT_TERMINAL_PROMPT=0
              "GIT_SSH_COMMAND=${ssh_command} -o BatchMode=yes -o ConnectTimeout=15"
              "${_uring_overlay_git}" clone --quiet "${source}" "${stage}"
      RESULT_VARIABLE result OUTPUT_QUIET
      ERROR_VARIABLE git_error ERROR_STRIP_TRAILING_WHITESPACE TIMEOUT 180)
    if(result STREQUAL "0")
      file(RENAME "${stage}" "${destination}" RESULT published)
      if(published STREQUAL "0")
        return()
      endif()
      file(REMOVE_RECURSE "${stage}")
      message(FATAL_ERROR "Cannot publish vcpkg overlay at ${destination}: ${published}")
    endif()
    file(REMOVE_RECURSE "${stage}")
  endforeach()
  message(FATAL_ERROR
    "Cannot clone trunkszi/vcpkg (last git result: ${result}).\n"
    "Last git stderr:\n${git_error}\n"
    "Clone it manually before configuring:\n"
    "  git clone ${https} \"${destination}\"")
endfunction()

_uring_clone_vcpkg_overlay("${_uring_overlay_default}")
