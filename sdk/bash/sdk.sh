# Stratum local JSON protocol v1. Bash + jq (optional runtime dependency).
# jq accepts lone low surrogates by replacing them. Reject both lone forms
# before parsing; a valid escaped high + low pair remains legal.
stratum_surrogates() {
    local raw=$1 i=0 inside=0 c hex code low
    for ((i=0;i<${#raw};i++)); do
        c=${raw:i:1}
        if [[ $c == '"' ]]; then
            inside=$((1-inside))
        elif [[ $c == '\' && $inside == 1 ]]; then
            i=$((i+1))
            if [[ ${raw:i:1} == u ]]; then
                hex=${raw:i+1:4}
                [[ $hex =~ ^[0-9A-Fa-f]{4}$ ]] || return 1
                code=$((16#$hex))
                i=$((i+4))
                if (( code>=0xdc00 && code<=0xdfff )); then
                    return 1
                elif (( code>=0xd800 && code<=0xdbff )); then
                    [[ ${raw:i+1:2} == '\u' ]] || return 1
                    hex=${raw:i+3:4}
                    [[ $hex =~ ^[0-9A-Fa-f]{4}$ ]] || return 1
                    low=$((16#$hex))
                    ((low>=0xdc00 && low<=0xdfff)) || return 1
                    i=$((i+6))
                fi
            fi
        fi
    done
}
stratum_reply() {
    local kind=$1 id=${2:-probe} frame duplicate normalized remainder quoted
    local LC_ALL=C
    # -n with delimiter NUL: success means 513 bytes OR a NUL was encountered.
    if IFS= LC_ALL=C read -r -d '' -n 513 frame; then return 1; fi
    # jq replaces invalid UTF-8; preserve the input with a sentinel to detect that.
    normalized=$(printf '%s' "$frame" | jq -Rrsj .; printf '.')
    [[ $normalized == "$frame." ]] || return 1
    stratum_surrogates "$frame" || return 1
    if [[ $kind == ping ]]; then
        # Unlike jq's numeric comparison, protocol requires JSON integer token 1.
        quoted='"([^"\\]|\\.)*"'
        remainder=$frame
        while [[ $remainder =~ $quoted ]]; do
            remainder=${remainder/"${BASH_REMATCH[0]}"/}
        done
        [[ $remainder =~ ^[[:space:]{}:,]*1[[:space:]{}:,]*$ ]] || return 1
    fi
    # Every scalar leaf and container close identifies a field occurrence.
    # Detect duplicate JSON object fields before jq's ordinary parser can collapse them.
    # jq 1.6 requires a trailing newline for slurped streaming events.
    duplicate=$(printf '%s\n' "$frame" | jq -s --stream -e '
      [ .[] | if length == 2 then .[0] else .[0][:-1] end | select(length > 0) ]
      | group_by(.) | any(length > 1)' 2>/dev/null) || [[ $duplicate == false ]] || return 1
    [[ $duplicate == false ]] || return 1
    local result
    result=$(printf '%s' "$frame" | jq -cse --arg kind "$kind" --arg id "$id" '
        def fields($expected): type == "object" and keys == ($expected|sort);
        def atom($pattern;$max): type == "string" and utf8bytelength <= $max and (test("[^ -~]")|not) and test($pattern);
        def version: atom("^[A-Za-z0-9:._+~^-]+$";128);
        if length != 1 then error("expected one message") else .[0] end
        | if $kind == "ping" then
            if fields(["id","protocol","schema","payload"]) and .id == $id and
                (.id|atom("^[A-Za-z0-9_-]+$";64)) and .id != "os_release" and .id != "os-release"
                and .protocol == 1 and .schema == "ping" and .payload == "ping"
            then {id:.id,protocol:1,schema:"ping",payload:"pong"} else error("invalid ping") end
          elif $kind == "package_request" then
            if fields(["package","desired_version","observation"]) and
               (.package|atom("^[A-Za-z0-9][A-Za-z0-9@._+-]*$";128))
               and (.desired_version|version)
            then .desired_version as $desired | .observation |
               if fields(["state","version"]) and .state=="installed" and (.version|version)
               then if .version==$desired then "match" else "mismatch" end
               elif fields(["state"]) and (.state=="missing" or .state=="query_error")
               then .state else error("invalid observation") end
            else error("invalid assessment") end
          elif $kind == "verdict" then
            if .=="match" or .=="mismatch" or .=="missing" or .=="query_error" then . else error("invalid verdict") end
          elif $kind == "os_release" then
            if (fields(["id","version_id"]) or fields(["id"])) and (.id|type=="string")
                and (.version_id|type=="string" or type=="null")
            then {id:.id,version_id:.version_id} else error("invalid OS release") end
          else error("unknown schema") end
    ') || return 1
    [[ ${#result} -lt 512 ]] || return 1
    printf '%s\n' "$result"
}
