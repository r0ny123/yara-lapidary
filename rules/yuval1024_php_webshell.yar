// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/yuval1024/registry-malware-scanner-poc/blob/1c82c362489a1fdf4e12973eb9c7c346567a8e2c/src/registry_malware_scanner/rules/yara/php_webshell.yar
// Pinned: https://raw.githubusercontent.com/yuval1024/registry-malware-scanner-poc/1c82c362489a1fdf4e12973eb9c7c346567a8e2c/src/registry_malware_scanner/rules/yara/php_webshell.yar
// Author: yuval1024
// License: Apache-2.0
// Fetched: 2026-12-29
// Techniques: match-offset-arithmetic, nested-loop
// Expect: pass

/*
 * Capability: a PHP page that executes what the HTTP request tells it to. An
 * execution function or request data alone is ordinary PHP and matches nothing.
 * Request data as the argument of an execution function is MEDIUM
 * (php_request_to_exec_sink); the same call with the request data decoded on the
 * way, or within 512 bytes of a comparison of a request header or cookie with a
 * constant, is HIGH (php_webshell_wrapped). The rules look at bytes, so they also match a
 * script that carries the PHP text in a string (a generator). Request data first
 * stored in a variable is not followed. See docs/yara-rule.md, "The other
 * packaged YARA rules".
 *
 * Notes for maintainers
 * ---------------------
 * - Every repetition is bounded: these rules run on hostile input.
 * - The character class in front of each function name rejects method and
 *   static calls and longer names (a database handle's own exec method, a
 *   function whose name merely ends in "exec").
 * - The gate is a private helper rule and never produces a finding; its severity
 *   meta only satisfies the house rule that every rule documents one.
 * - $sink_call and $sink_backtick appear twice, in the public MEDIUM rule (which
 *   reports them as evidence) and in the private gate helper (which needs their
 *   offsets). Keep the two copies identical; a test compares them.
 * - Only the first 64 calls of a file are tried as the centre of the gate window.
 */

private rule php_secret_gate_near_exec_sink
{
    meta:
        author      = "registry-malware-scanner"
        description = "Private helper of php_webshell_wrapped, never reported on its own. A comparison of a request header, the user agent or a cookie with a constant lies within 512 bytes of a call that executes request data."
        severity    = "LOW"

    strings:
        $sink_call     = /[^A-Za-z0-9_>:$\\](eval|assert|system|passthru|shell_exec|exec|popen|proc_open|create_function)[ \t\r\n]{0,8}\([ \t\r\n]{0,8}@?((stripslashes|trim|urldecode|rawurldecode)[ \t\r\n]{0,4}\([ \t\r\n]{0,4}){0,2}@?\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER[ \t]{0,2}\[[ \t]{0,2}['"]HTTP_)/ nocase ascii
        $sink_backtick = /(=|echo|print|return)[ \t]{0,4}`[^`\r\n]{0,80}\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)[^`\r\n]{0,80}`[ \t]{0,4};/ ascii

        // A request header or cookie (optionally hashed) compared with a constant.
        $gate_compare  = /\$_(SERVER[ \t]{0,2}\[[ \t]{0,2}['"]HTTP_[A-Za-z0-9_]{1,40}['"][ \t]{0,2}\]|COOKIE[ \t]{0,2}\[[^\]\r\n]{1,40}\])[ \t]{0,2}\){0,3}[ \t]{0,4}[!=]==?[ \t]{0,4}['"]/ ascii
        $gate_reversed = /['"][ \t]{0,4}[!=]==?[ \t]{0,4}((md5|sha1|crc32|hash)[ \t]{0,2}\([^$;\r\n]{0,24})?\$_(SERVER[ \t]{0,2}\[[ \t]{0,2}['"]HTTP_|COOKIE[ \t]{0,2}\[)/ nocase ascii
        $gate_hash     = /hash_equals[ \t]{0,2}\([^;\r\n]{0,120}\$_(SERVER[ \t]{0,2}\[[ \t]{0,2}['"]HTTP_|COOKIE[ \t]{0,2}\[)/ nocase ascii
        // The user agent searched for a marker.
        $gate_agent    = /(strpos|stripos|strstr|stristr|preg_match)[ \t]{0,2}\([^;\r\n]{0,80}\$_SERVER[ \t]{0,2}\[[ \t]{0,2}['"]HTTP_USER_AGENT/ nocase ascii

    condition:
        for any i in (1..64) : (
            for any of ($gate_*) : ( $ in (@sink_call[i] - 512 .. @sink_call[i] + 512) )
        ) or
        for any i in (1..64) : (
            for any of ($gate_*) : ( $ in (@sink_backtick[i] - 512 .. @sink_backtick[i] + 512) )
        )
}

rule php_request_to_exec_sink
{
    meta:
        author          = "registry-malware-scanner"
        description     = "PHP executes request data. A PHP execution function (code evaluation, a shell command, or the backtick operator) is called with a request superglobal as its argument, so whoever sends the request chooses what runs on the server. Web shells and deliberately vulnerable examples look like this."
        severity        = "MEDIUM"
        capability      = "php_request_code_execution"
        false_positives = "Fixed commands, request data that is only read or validated, database exec methods and plugin code that saves form fields do not match. Known to match: documentation, tutorials and tests that quote the construct verbatim, and generators that emit it. Not matched: request data that is first stored in a variable."

    strings:
        $sink_call     = /[^A-Za-z0-9_>:$\\](eval|assert|system|passthru|shell_exec|exec|popen|proc_open|create_function)[ \t\r\n]{0,8}\([ \t\r\n]{0,8}@?((stripslashes|trim|urldecode|rawurldecode)[ \t\r\n]{0,4}\([ \t\r\n]{0,4}){0,2}@?\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER[ \t]{0,2}\[[ \t]{0,2}['"]HTTP_)/ nocase ascii
        $sink_backtick = /(=|echo|print|return)[ \t]{0,4}`[^`\r\n]{0,80}\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)[^`\r\n]{0,80}`[ \t]{0,4};/ ascii

    condition:
        any of them
}

rule php_webshell_wrapped
{
    meta:
        author          = "registry-malware-scanner"
        description     = "PHP executes request data that is decoded first or sits near a secret check. Request data reaches a PHP execution function through at least one decoder (base64, inflate, rot13, hex), or the call sits within 512 bytes of a comparison of a request header, the user agent or a cookie with a constant. A decoder hides the payload, and a web shell often checks such a secret to keep other visitors out; the rule sees only that the comparison is near the call, not that it guards it. Together with request-driven execution that is the shape of a web shell."
        severity        = "HIGH"
        capability      = "php_webshell"
        false_positives = "Ordinary header and cookie checks, and decoding of request data that is not executed, do not match. Known to match: documentation and tests that quote the construct verbatim, and generators that emit it. When the gate alone raises this rule it carries no evidence of its own; the php_request_to_exec_sink finding in the same file shows the call."

    strings:
        $sink_decoded = /[^A-Za-z0-9_>:$\\](eval|assert|system|passthru|shell_exec|exec|popen|proc_open|create_function)[ \t\r\n]{0,8}\([ \t\r\n]{0,8}@?((stripslashes|trim|urldecode|rawurldecode)[ \t\r\n]{0,4}\([ \t\r\n]{0,4}){0,2}(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|convert_uudecode)[ \t\r\n]{0,4}\([ \t\r\n]{0,4}((base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|convert_uudecode|stripslashes|trim|urldecode|rawurldecode)[ \t\r\n]{0,4}\([ \t\r\n]{0,4}){0,5}@?\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)/ nocase ascii

    condition:
        $sink_decoded or php_secret_gate_near_exec_sink
}
