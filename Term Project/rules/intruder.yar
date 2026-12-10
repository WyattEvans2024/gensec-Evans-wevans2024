/*
    intruder.yar - YARA rules for the code integrity monitor.

    Every rule carries two meta fields that scanner.py reports:
      description  what the match means, in plain words
      severity     critical, high, medium or low

    Secrets are matched by their documented formats; the EICAR test string
    is written in hex so antivirus software does not flag this file itself.
    Text patterns match both single-byte text and UTF-16 ("ascii wide"), so a
    script saved as UTF-16, as Windows tools often do, is not missed.
*/

rule Base64_Exec
{
    meta:
        description = "Decodes base64 (or a similar encoding) and runs the result with eval/exec, a common way to hide malicious code"
        severity = "high"
    strings:
        $py_decode = /\b(exec|eval)\s*\(\s*(compile\s*\(\s*)?((zlib\.decompress|marshal\.loads)\s*\(\s*){0,2}(\w+\.)?(b64decode|b32decode|b85decode|a85decode|decodebytes|urlsafe_b64decode)\s*\(/ ascii wide
        $py_import = /\b(exec|eval)\s*\(\s*__import__\s*\(\s*['"]base64['"]\s*\)/ ascii wide
        $py_codecs = /\b(exec|eval)\s*\(\s*codecs\.decode\s*\([^\n]{0,500}['"]base64['"]/ ascii wide
        $js_atob = /\beval\s*\(\s*(window\.)?atob\s*\(/ ascii wide
        $php_decode = /\b(eval|assert)\s*\(\s*((gzinflate|gzuncompress|gzdecode|str_rot13)\s*\(\s*)*base64_decode\s*\(/ ascii wide nocase
        $ps_b64 = /\b(iex|invoke-expression)\b[^\n]{0,200}frombase64string/ ascii wide nocase
        $js_buffer = /\beval\s*\(\s*Buffer\.from\s*\([^\n]{0,300}['"]base64['"]/ ascii wide
        $js_function = /\bnew\s+Function\s*\(\s*(window\.)?atob\s*\(/ ascii wide
    condition:
        any of them
}

rule Base64_Then_Exec
{
    meta:
        description = "Decodes base64 and also calls exec/eval in the same file; the decoded data may be what gets run"
        severity = "medium"
    strings:
        $decode = /\b(b64decode|base64_decode|atob)\s*\(/ ascii wide
        $exec = /\b(exec|eval)\s*\(/ ascii wide
        $method = /\.(exec|eval)\s*\(/ ascii wide
    condition:
        // At least one exec/eval must not be a method call. Every method call
        // such as obj.eval( is matched once by $method and once by $exec, so
        // more $exec matches than $method matches means a plain call exists.
        // Comparing counts stays linear however many method calls a file has.
        $decode and not Base64_Exec and #exec > #method
}

rule Reverse_Shell
{
    meta:
        description = "Connects out to a remote host and hands it an interactive shell (reverse shell)"
        severity = "critical"
    strings:
        $dev_tcp = /\/dev\/(tcp|udp)\/[^\s\/]{1,255}\/[0-9]{1,5}/ ascii wide
        $nc_exec = /\b(nc|ncat|netcat)(\.exe)?\s[^\n]{0,100}-[ec]\s+['"]?((\/bin\/)?(ba|z|da)?sh\b|cmd(\.exe)?|powershell)/ ascii wide nocase
        $mkfifo_nc = /mkfifo\s[^\n]{0,100}\b(nc|ncat|netcat)\b/ ascii wide
        $socat = /\bsocat\s[^\n]{0,100}exec:/ ascii wide nocase
        $php_fsock = /\bfsockopen\s*\([^\n]{0,200}\b(exec|shell_exec|system|passthru|popen|proc_open)\s*\(\s*['"](\/bin\/)?(ba|z|da)?sh\b/ ascii wide
        $py_socket = /\bsocket\.(socket|create_connection)\s*\(|\bsocket\s*\(\s*\)/ ascii wide
        // The socket's descriptor is copied onto stdin, stdout or stderr
        // (the target may be a loop variable, as in "for f in (0,1,2)")...
        $py_dup2 = /\bos\.dup2\s*\(\s*\w+\.fileno\s*\(\s*\)\s*,/ ascii wide
        // ...or a shell is started with the socket as its stdin. The stdin value
        // must start lowercase, so the constants PIPE, DEVNULL and None are not
        // matched (YARA regexes have no lookahead to exclude them by name). The
        // bounded gap may cross newlines, since formatters such as black put
        // each argument on its own line, but not a ";" ending the statement...
        $py_shell = /\b(subprocess\.)?(call|Popen|run|check_call|check_output)\s*\(\s*\[?\s*['"](\/bin\/(ba|z|da)?sh|cmd(\.exe)?|powershell(\.exe)?)(\s+-i)?['"][^;]{0,150}\bstdin\s*=\s*[a-z_]\w*(\.fileno\s*\(\s*\))?\s*[,)]/ ascii wide
        // ...or a shell is spawned on a pseudo-terminal...
        $py_pty = /\bpty\.spawn\s*\(\s*\[?\s*['"](\/bin\/)?(ba|z|da)?sh['"]/ ascii wide
        // ...or a descriptor held in a variable is copied onto stdin, stdout or
        // stderr (0, 1, 2 or sys.stdin.fileno() and the like) and the process
        // is then replaced by a shell.
        $py_dup2_std = /\bos\.dup2\s*\(\s*\w+\s*,\s*([012]|sys\.(stdin|stdout|stderr)\.fileno\s*\(\s*\))\s*\)/ ascii wide
        $py_exec_shell = /\bos\.exec[lv]p?e?\s*\(\s*['"](\/bin\/)?(ba|z|da)?sh['"]/ ascii wide
        $ps_tcp = /New-Object\s+(-TypeName\s+)?(System\.)?Net\.Sockets\.TCPClient|\[(System\.)?Net\.Sockets\.TCPClient\]::new/ ascii wide nocase
        $ps_stream = ".GetStream()" ascii wide nocase
    condition:
        $dev_tcp or $nc_exec or $mkfifo_nc or $socat or $php_fsock
        or ($py_socket and ($py_dup2 or $py_shell or $py_pty or ($py_dup2_std and $py_exec_shell)))
        or ($ps_tcp and $ps_stream)
}

rule PowerShell_Encoded_Command
{
    meta:
        description = "Starts PowerShell with a base64-encoded command (-EncodedCommand or a short form of it), which hides what it runs"
        severity = "high"
    strings:
        $encoded = /\b(powershell|pwsh)(\.exe)?\b[^\n]{0,200}[\s'"][-\/](ec|e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)['"]?[\s,]+['"]?[A-Za-z0-9+\/]{20,}={0,2}/ ascii wide nocase
    condition:
        $encoded
}

rule Download_And_Execute
{
    meta:
        description = "Downloads code from the internet and runs it straight away (download-and-run)"
        severity = "high"
    strings:
        // The download is piped into a shell, or into an interpreter that reads
        // the script from the pipe: no arguments, or "-" followed by the
        // script's own arguments, so "| python -m json.tool" is not matched. The
        // interpreter may end a line, a statement, a quoted string
        // (os.system("... | python3")) or the file. Both targets share one regex
        // so the gap after each curl or wget is scanned only once, and the gap
        // is 120 bytes (room for a long URL and options) so a megabyte of
        // "curl curl curl ..." still scans in well under a second.
        $pipe_to_run = /\b(curl|wget)\b[^\n|]{0,120}\|\s*(sudo\s+)?((ba|z|da|k)?sh\b|(python[0-9.]*|perl|ruby)(\s+-(\s[^\n|]{0,200})?)?[ \t]*(\r?\n|[;&)'"`]|$))/ ascii wide
        $shell_substitution = /\b(ba|z)?sh\s+(-c\s+['"]?\$\(\s*|<\(\s*)(curl|wget)\b/ ascii wide
        $ps_download_run = /(downloadfile|-outfile)\b[^\n]{0,300}\b(start-process|saps)\b/ ascii wide nocase
        $iex_download = /\b(iex|invoke-expression)\b[^\n]{0,100}(downloadstring|downloadfile|invoke-webrequest|iwr|invoke-restmethod|irm)\b/ ascii wide nocase
        $download_iex = /\b(downloadstring|invoke-webrequest|iwr|invoke-restmethod|irm)\b[^\n]{0,300}\|\s*(iex|invoke-expression)\b/ ascii wide nocase
        $certutil = /\bcertutil(\.exe)?\s[^\n]{0,50}[-\/]urlcache\b/ ascii wide nocase
        $bitsadmin = /\bbitsadmin(\.exe)?\s[^\n]{0,50}\/transfer\b/ ascii wide nocase
        $mshta = /\bmshta(\.exe)?\s+['"]?https?:\/\// ascii wide nocase
        $regsvr32 = /\bregsvr32(\.exe)?\s[^\n]{0,100}\/i:https?:\/\// ascii wide nocase
        $py_exec_url = /\b(exec|eval)\s*\(\s*(urllib\.request\.|request\.)?urlopen\s*\(/ ascii wide
        $py_exec_requests = /\b(exec|eval)\s*\(\s*requests\.get\s*\(/ ascii wide
    condition:
        any of them
}

rule Crypto_Miner
{
    meta:
        description = "Refers to cryptocurrency mining pools or miner software"
        severity = "high"
    strings:
        $stratum = /stratum\+(tcp|ssl|tls):\/\// ascii wide nocase
        $xmrig = "xmrig" ascii wide nocase
        $minerd = /\bminerd\b/ ascii wide
        $cpuminer = "cpuminer" ascii wide nocase
        $cryptonight = "cryptonight" ascii wide nocase
        $donate_level = /["-]donate-level\b/ ascii wide nocase
        $coinhive = "coinhive" ascii wide nocase
        $nicehash = "nicehash" ascii wide nocase
        $pools = /\b(supportxmr|minexmr|nanopool|2miners|f2pool|hashvault|moneroocean)\.(com|org|net|pro|stream)\b/ ascii wide nocase
    condition:
        any of them
}

rule PHP_Webshell
{
    meta:
        description = "PHP that runs code or system commands taken straight from a web request (webshell)"
        severity = "critical"
    strings:
        $eval_input = /\b(eval|assert|create_function)\s*\([^;\n]{0,50}\$_(GET|POST|REQUEST|COOKIE|SERVER)\b/ ascii wide nocase
        $command_input = /\b(system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\([^;\n]{0,50}\$_(GET|POST|REQUEST|COOKIE)\b/ ascii wide nocase
        // A backtick command used as a value, not a Markdown or comment code span.
        $backtick_input = /(=|\becho|\bprint|\breturn)\s*`[^`\n]{0,50}\$_(GET|POST|REQUEST|COOKIE)\b/ ascii wide
        $input_as_function = /\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]\n]{1,50}\]\s*\(/ ascii wide
        $preg_eval = /preg_replace\s*\(\s*['"]\/[^'"\n]{0,200}\/[a-z]*e[a-z]*['"]/ ascii wide nocase
        // Two steps: request input is stored in a variable, and later a plain
        // function call runs a variable. The sink must follow a line break or a
        // character that is not ">", ":" or part of a name, with only spaces
        // between, so method and static calls such as $db->exec($sql),
        // $db -> exec($sql) and Db::exec($q) are not matched.
        $assign_input = /\$\w+\s*=\s*\$_(GET|POST|REQUEST|COOKIE)\b/ ascii wide nocase
        $run_variable = /(\n|[^\w$>:\s]|\b(echo|print|return|else|and|or|xor))\s*(eval|assert|system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*\$\w+\s*[,)]/ ascii wide nocase
    condition:
        $eval_input or $command_input or $backtick_input or $input_as_function or $preg_eval
        // The last run comes after the first assignment. Reading two offsets
        // costs the same however many matches there are, so this stays linear.
        or ($assign_input and $run_variable and @run_variable[#run_variable] > @assign_input[1])
}

rule AWS_Access_Key
{
    meta:
        description = "Hardcoded AWS access key ID (starts with AKIA or ASIA)"
        severity = "high"
    strings:
        $key = /\b(AKIA|ASIA)[0-9A-Z]{16}\b/ ascii wide
    condition:
        $key
}

rule Private_Key
{
    meta:
        description = "Hardcoded private key (PEM or OpenSSH format)"
        severity = "critical"
    strings:
        $pem = /-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY( BLOCK)?-----/ ascii wide
    condition:
        $pem
}

rule Google_API_Key
{
    meta:
        description = "Hardcoded Google API key (starts with AIza)"
        severity = "high"
    strings:
        $key = /\bAIza[0-9A-Za-z_\-]{35}/ ascii wide
    condition:
        $key
}

rule Anthropic_API_Key
{
    meta:
        description = "Hardcoded Anthropic API key (starts with sk-ant-)"
        severity = "critical"
    strings:
        $key = /\bsk-ant-[A-Za-z0-9_\-]{20,}/ ascii wide
    condition:
        $key
}

rule EICAR_Test_String
{
    meta:
        description = "EICAR antivirus test string: harmless, but only ever used to test malware detection"
        severity = "medium"
    strings:
        // The full 68-byte EICAR string, in hex.
        $eicar = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24
                   45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53
                   54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        $eicar
}
