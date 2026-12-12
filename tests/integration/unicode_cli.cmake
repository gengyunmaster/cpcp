set(root "${CPCP_PROBE_DIR}/unicode-cli-test")
set(password "${root}/password.txt")
set(repo "${root}/repo")
set(source "${root}/source")
set(restored "${root}/restored")
set(single "${root}/single")
set(book "超对称粒子物理导论9787030812056.pdf")
set(accented "café-📦.txt")
file(REMOVE_RECURSE "${root}")
file(MAKE_DIRECTORY "${root}" "${source}/文档")
file(WRITE "${password}" "test password\n")
file(CHMOD "${password}" PERMISSIONS OWNER_READ OWNER_WRITE)
file(WRITE "${source}/文档/${book}" "中文内容\n")
file(WRITE "${source}/${accented}" "unicode content\n")

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" repo init "${repo}"
        --password-file "${password}" --kdf-memory 8MiB --kdf-iterations 1
        --chunk-size 1MiB
    RESULT_VARIABLE init_result
    ERROR_VARIABLE init_error
)
if(NOT init_result EQUAL 0)
    message(FATAL_ERROR "Repository init failed: ${init_error}")
endif()
execute_process(
    COMMAND "${CPCP_EXECUTABLE}" backup add "${source}"
        --repo "${repo}" --password-file "${password}"
    RESULT_VARIABLE backup_result
    ERROR_VARIABLE backup_error
)
if(NOT backup_result EQUAL 0)
    message(FATAL_ERROR "Unicode backup failed: ${backup_error}")
endif()

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" backup check "${source}"
        --repo "${repo}" --password-file "${password}" --content --verify-repo
    RESULT_VARIABLE check_result
    OUTPUT_VARIABLE check_output
    ERROR_VARIABLE check_error
)
if(NOT check_result EQUAL 0)
    message(FATAL_ERROR "Unicode check failed: ${check_error}")
endif()
string(FIND "${check_output}" "verified  文档/${book}" book_position)
string(FIND "${check_output}" "verified  ${accented}" accented_position)
if(book_position EQUAL -1 OR accented_position EQUAL -1)
    message(FATAL_ERROR "Check did not preserve UTF-8 paths: ${check_output}")
endif()

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" backup check "${source}"
        --repo "${repo}" --password-file "${password}" --content --verify-repo --ndjson
    RESULT_VARIABLE ndjson_result
    OUTPUT_VARIABLE ndjson_output
    ERROR_VARIABLE ndjson_error
)
if(NOT ndjson_result EQUAL 0)
    message(FATAL_ERROR "Unicode NDJSON check failed: ${ndjson_error}")
endif()
string(FIND "${ndjson_output}" "\"path\":\"文档/${book}\"" ndjson_position)
if(ndjson_position EQUAL -1)
    message(FATAL_ERROR "NDJSON did not preserve the UTF-8 path: ${ndjson_output}")
endif()

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" snapshot ls 1 --root index:0
        --repo "${repo}" --password-file "${password}" --json
    RESULT_VARIABLE browse_result
    OUTPUT_VARIABLE browse_output
    ERROR_VARIABLE browse_error
)
if(NOT browse_result EQUAL 0)
    message(FATAL_ERROR "Unicode snapshot browse failed: ${browse_error}")
endif()
string(FIND "${browse_output}" "\"path\": \"文档/${book}\"" browse_position)
if(browse_position EQUAL -1)
    message(FATAL_ERROR "Snapshot browse did not preserve the UTF-8 path: ${browse_output}")
endif()

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" snapshot restore latest-complete --to "${restored}"
        --repo "${repo}" --password-file "${password}" --json
    RESULT_VARIABLE restore_result
    ERROR_VARIABLE restore_error
)
if(NOT restore_result EQUAL 0)
    message(FATAL_ERROR "Unicode restore failed: ${restore_error}")
endif()
file(READ "${restored}/source/文档/${book}" book_content)
file(READ "${restored}/source/${accented}" accented_content)
if(NOT book_content STREQUAL "中文内容\n" OR NOT accented_content STREQUAL "unicode content\n")
    message(FATAL_ERROR "Restored Unicode paths or contents are incorrect")
endif()

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" snapshot restore latest-complete --root index:0
        --path "文档/${book}" --to "${single}"
        --repo "${repo}" --password-file "${password}"
    RESULT_VARIABLE single_result
    ERROR_VARIABLE single_error
)
if(NOT single_result EQUAL 0)
    message(FATAL_ERROR "Selective Unicode restore failed: ${single_error}")
endif()
file(READ "${single}/source/文档/${book}" single_content)
if(NOT single_content STREQUAL "中文内容\n")
    message(FATAL_ERROR "Selectively restored Unicode file is incorrect")
endif()

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" backup check "${restored}/source"
        --root index:0 --content --verify-repo
        --repo "${repo}" --password-file "${password}" --json
    RESULT_VARIABLE restored_check_result
    OUTPUT_VARIABLE restored_check_output
    ERROR_VARIABLE restored_check_error
)
if(NOT restored_check_result EQUAL 0)
    message(FATAL_ERROR "Restored Unicode check failed: ${restored_check_error}")
endif()
string(FIND "${restored_check_output}" "\"path\": \"文档/${book}\"" restored_check_position)
if(restored_check_position EQUAL -1)
    message(FATAL_ERROR "Restored check omitted the UTF-8 path: ${restored_check_output}")
endif()

if(DEFINED CPCP_CONPTY_TEST)
    execute_process(
        COMMAND "${CPCP_CONPTY_TEST}" "${CPCP_EXECUTABLE}" "${source}" "${repo}" "${password}"
        RESULT_VARIABLE conpty_result
        OUTPUT_VARIABLE conpty_output
        ERROR_VARIABLE conpty_error
    )
    if(NOT conpty_result EQUAL 0)
        message(FATAL_ERROR "Windows console UTF-8 test failed: ${conpty_output} ${conpty_error}")
    endif()
endif()

file(REMOVE_RECURSE "${root}")
