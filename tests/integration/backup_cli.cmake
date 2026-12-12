set(root "${CPCP_PROBE_DIR}/backup-cli-test")
set(password "${root}/password.txt")
set(repo "${root}/repo")
set(source "${root}/source")
file(REMOVE_RECURSE "${root}")
file(MAKE_DIRECTORY "${root}" "${source}/sub")
file(WRITE "${password}" "test password\n")
file(CHMOD "${password}" PERMISSIONS OWNER_READ OWNER_WRITE)
file(WRITE "${source}/empty.txt" "")
file(WRITE "${source}/a.txt" "hello")
file(WRITE "${source}/duplicate.txt" "hello")
file(WRITE "${source}/sub/b.txt" "world")

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" repo init "${repo}"
        --password-file "${password}" --kdf-memory 8MiB --kdf-iterations 1
        --chunk-size 1MiB
    RESULT_VARIABLE init_result
    OUTPUT_VARIABLE init_output
    ERROR_VARIABLE init_error
)
if(NOT init_result EQUAL 0)
    message(FATAL_ERROR "Repository init failed: ${init_error}")
endif()

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" backup add "${source}"
        --repo "${repo}" --password-file "${password}" --json
    RESULT_VARIABLE first_result
    OUTPUT_VARIABLE first_output
    ERROR_VARIABLE first_error
)
if(NOT first_result EQUAL 0)
    message(FATAL_ERROR "First backup failed ${first_result}: ${first_error}")
endif()
if(NOT first_output MATCHES "\"generation\": \"1\"")
    message(FATAL_ERROR "First backup did not publish generation 1: ${first_output}")
endif()
if(NOT first_output MATCHES "\"new_chunks\": \"2\"")
    message(FATAL_ERROR "First backup new chunk count is wrong: ${first_output}")
endif()
if(NOT first_output MATCHES "\"deduplicated_chunks\": \"1\"")
    message(FATAL_ERROR "First backup deduplication count is wrong: ${first_output}")
endif()
if(NOT first_output MATCHES "\"mode\": \"auto\""
    OR NOT first_output MATCHES "\"level\": 22")
    message(FATAL_ERROR "Default compression policy is wrong: ${first_output}")
endif()

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" backup add "${source}"
        --repo "${repo}" --password-file "${password}" --json
    RESULT_VARIABLE second_result
    OUTPUT_VARIABLE second_output
    ERROR_VARIABLE second_error
)
if(NOT second_result EQUAL 0)
    message(FATAL_ERROR "Second backup failed ${second_result}: ${second_error}")
endif()
if(NOT second_output MATCHES "\"generation\": \"2\"")
    message(FATAL_ERROR "Second backup did not publish generation 2: ${second_output}")
endif()
if(NOT second_output MATCHES "\"new_chunks\": \"0\"")
    message(FATAL_ERROR "Second backup created unexpected chunks: ${second_output}")
endif()
if(NOT second_output MATCHES "\"deduplicated_chunks\": \"3\"")
    message(FATAL_ERROR "Second backup deduplication count is wrong: ${second_output}")
endif()

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" backup add "${source}"
        --repo "${repo}" --password-file "${password}" --compression=off --json
    RESULT_VARIABLE disabled_result
    OUTPUT_VARIABLE disabled_output
    ERROR_VARIABLE disabled_error
)
if(NOT disabled_result EQUAL 0)
    message(FATAL_ERROR "Disabled compression failed ${disabled_result}: ${disabled_error}")
endif()
if(NOT disabled_output MATCHES "\"mode\": \"off\""
    OR NOT disabled_output MATCHES "\"level\": null")
    message(FATAL_ERROR "Disabled compression report is invalid: ${disabled_output}")
endif()

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" backup add "${source}"
        --repo "${repo}" --password-file "${password}" --json
        --compression=auto --compression-level 3
        --compression-rule "\\.txt$=22"
        --compression-rule "\\.(zip|rar|7z|mp4)$|\\.tar\\.gz$=off"
    RESULT_VARIABLE rules_result
    OUTPUT_VARIABLE rules_output
    ERROR_VARIABLE rules_error
)
if(NOT rules_result EQUAL 0)
    message(FATAL_ERROR "Compression rules failed ${rules_result}: ${rules_error}")
endif()
if(NOT rules_output MATCHES "\"level\": 3"
    OR NOT rules_output MATCHES "\"pattern\":")
    message(FATAL_ERROR "Compression rule report is invalid: ${rules_output}")
endif()

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" backup add "${source}"
        --repo "${repo}" --password-file "${password}"
        --compression=off --compression-level 3
    RESULT_VARIABLE conflicting_result
    ERROR_VARIABLE conflicting_error
)
if(NOT conflicting_result EQUAL 2)
    message(FATAL_ERROR "Disabled compression accepted an explicit level: ${conflicting_error}")
endif()
execute_process(
    COMMAND "${CPCP_EXECUTABLE}" backup add "${source}"
        --repo "${repo}" --password-file "${password}" --compression-rule "[=off"
    RESULT_VARIABLE invalid_rule_result
    ERROR_VARIABLE invalid_rule_error
)
if(NOT invalid_rule_result EQUAL 2)
    message(FATAL_ERROR "Invalid compression regex was accepted: ${invalid_rule_error}")
endif()
execute_process(
    COMMAND "${CPCP_EXECUTABLE}" backup add "${source}"
        --repo "${repo}" --password-file "${password}" --compression-level 23
    RESULT_VARIABLE invalid_level_result
    ERROR_VARIABLE invalid_level_error
)
if(NOT invalid_level_result EQUAL 2)
    message(FATAL_ERROR "Invalid compression level was accepted: ${invalid_level_error}")
endif()

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" repo prune --keep-last 2
        --repo "${repo}" --password-file "${password}" --dry-run --json
    RESULT_VARIABLE prune_plan_result
    OUTPUT_VARIABLE prune_plan_output
    ERROR_VARIABLE prune_plan_error
)
if(NOT prune_plan_result EQUAL 0
    OR NOT prune_plan_output MATCHES "\"schema\": \"cpcp.repo-prune.v1\""
    OR NOT prune_plan_output MATCHES "\"dry_run\": true")
    message(FATAL_ERROR "Retention dry-run failed: ${prune_plan_error} ${prune_plan_output}")
endif()

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" repo prune --keep-last 2
        --repo "${repo}" --password-file "${password}"
    RESULT_VARIABLE unconfirmed_prune_result
    ERROR_VARIABLE unconfirmed_prune_error
)
if(NOT unconfirmed_prune_result EQUAL 2)
    message(FATAL_ERROR "Unconfirmed retention prune returned ${unconfirmed_prune_result}")
endif()

execute_process(
    COMMAND "${CPCP_EXECUTABLE}" repo prune --keep-last 2
        --repo "${repo}" --password-file "${password}" --yes --json
    RESULT_VARIABLE prune_result
    OUTPUT_VARIABLE prune_output
    ERROR_VARIABLE prune_error
)
if(NOT prune_result EQUAL 0 OR NOT prune_output MATCHES "\"retired\":")
    message(FATAL_ERROR "Confirmed retention prune failed: ${prune_error} ${prune_output}")
endif()

file(REMOVE_RECURSE "${root}")
