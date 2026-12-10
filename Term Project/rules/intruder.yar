/*
    intruder.yar - YARA rules for the code integrity monitor.

    Every rule carries two meta fields that scanner.py reports:
      description  what the match means, in plain words
      severity     critical, high, medium or low

    Secrets are matched by their documented formats; the EICAR test string
    is written in hex so antivirus software does not flag this file itself.
*/

rule Base64_Exec
{
    meta:
        description = "Decodes base64 (or a similar encoding) and runs the result with eval/exec, a common way to hide malicious code"
        severity = "high"
    strings:
        $py_decode = /\b(exec|eval)\s*\(\s*(compile\s*\(\s*)?(base64\.)?(b64decode|b32decode|b85decode|a85decode|decodebytes|urlsafe_b64decode)\s*\(/
        $py_import = /\b(exec|eval)\s*\(\s*__import__\s*\(\s*['"]base64['"]\s*\)/
        $py_codecs = /\b(exec|eval)\s*\(\s*codecs\.decode\s*\([^\n]{0,500}['"]base64['"]/
        $js_atob = /\beval\s*\(\s*(window\.)?atob\s*\(/
        $php_decode = /\b(eval|assert)\s*\(\s*((gzinflate|gzuncompress|gzdecode|str_rot13)\s*\(\s*)*base64_decode\s*\(/ nocase
    condition:
        any of them
}

rule Base64_Then_Exec
{
    meta:
        description = "Decodes base64 and also calls exec/eval in the same file; the decoded data may be what gets run"
        severity = "medium"
    strings:
        $decode = /\b(b64decode|base64_decode|atob)\s*\(/
        $exec = /\b(exec|eval)\s*\(/
    condition:
        $decode and $exec and not Base64_Exec
}

rule Reverse_Shell
{
    meta:
        description = "Connects out to a remote host and hands it an interactive shell (reverse shell)"
        severity = "critical"
    strings:
        $dev_tcp = /\/dev\/(tcp|udp)\/[^\s\/]{1,255}\/[0-9]{1,5}/
        $nc_exec = /\b(nc|ncat|netcat)(\.exe)?\s[^\n]{0,100}-[ec]\s+['"]?(\/bin\/(ba|z|da)?sh|cmd(\.exe)?|powershell)/ nocase
        $mkfifo_nc = /mkfifo\s[^\n]{0,100}\b(nc|ncat|netcat)\b/
        $py_socket = /\bsocket\.socket\s*\(/
        $py_dup2 = /\bos\.dup2\s*\(/
        $py_shell = /(pty\.spawn|subprocess\.(call|Popen|run|check_call|check_output)|os\.system)\s*\(\s*\[?\s*['"](\/bin\/(ba|z|da)?sh|cmd(\.exe)?|powershell)/
        $ps_tcp = /New-Object\s+(System\.)?Net\.Sockets\.TCPClient/ nocase
        $ps_stream = ".GetStream()" nocase
    condition:
        $dev_tcp or $nc_exec or $mkfifo_nc
        or ($py_socket and ($py_dup2 or $py_shell))
        or ($ps_tcp and $ps_stream)
}

rule PowerShell_Encoded_Command
{
    meta:
        description = "Starts PowerShell with a base64-encoded command (-EncodedCommand or a short form of it), which hides what it runs"
        severity = "high"
    strings:
        $encoded = /\b(powershell|pwsh)(\.exe)?\b[^\n]{0,200}[\s'"][-\/](ec|e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)['"]?[\s,]+['"]?[A-Za-z0-9+\/]{20,}={0,2}/ nocase
    condition:
        $encoded
}

rule Download_And_Execute
{
    meta:
        description = "Downloads code from the internet and runs it straight away (download-and-run)"
        severity = "high"
    strings:
        $pipe_to_shell = /\b(curl|wget)\b[^\n|]{0,300}\|\s*(sudo\s+)?(ba|z|da|k)?sh\b/
        $iex_download = /\b(iex|invoke-expression)\b[^\n]{0,100}(downloadstring|downloadfile|invoke-webrequest|iwr|invoke-restmethod|irm)\b/ nocase
        $download_iex = /\b(downloadstring|invoke-webrequest|iwr|invoke-restmethod|irm)\b[^\n]{0,300}\|\s*(iex|invoke-expression)\b/ nocase
        $certutil = /\bcertutil(\.exe)?\s[^\n]{0,50}-urlcache\b/ nocase
        $bitsadmin = /\bbitsadmin(\.exe)?\s[^\n]{0,50}\/transfer\b/ nocase
        $mshta = /\bmshta(\.exe)?\s+['"]?https?:\/\// nocase
        $regsvr32 = /\bregsvr32(\.exe)?\s[^\n]{0,100}\/i:https?:\/\// nocase
        $py_exec_url = /\b(exec|eval)\s*\(\s*(urllib\.request\.|request\.)?urlopen\s*\(/
        $py_exec_requests = /\b(exec|eval)\s*\(\s*requests\.get\s*\(/
    condition:
        any of them
}

rule Crypto_Miner
{
    meta:
        description = "Refers to cryptocurrency mining pools or miner software"
        severity = "high"
    strings:
        $stratum = /stratum\+(tcp|ssl|tls):\/\// nocase
        $xmrig = "xmrig" nocase
        $minerd = /\bminerd\b/
        $cpuminer = "cpuminer" nocase
        $cryptonight = "cryptonight" nocase
        $donate_level = "--donate-level" nocase
        $coinhive = "coinhive" nocase
        $nicehash = "nicehash" nocase
        $pools = /\b(supportxmr|minexmr|nanopool|2miners|f2pool|hashvault|moneroocean)\.(com|org|net|pro)\b/ nocase
    condition:
        any of them
}

rule PHP_Webshell
{
    meta:
        description = "PHP that runs code or system commands taken straight from a web request (webshell)"
        severity = "critical"
    strings:
        $eval_input = /\b(eval|assert|create_function)\s*\([^;\n]{0,50}\$_(GET|POST|REQUEST|COOKIE|SERVER)\b/ nocase
        $command_input = /\b(system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\([^;\n]{0,50}\$_(GET|POST|REQUEST|COOKIE)\b/ nocase
        $backtick_input = /`[^`\n]{0,50}\$_(GET|POST|REQUEST|COOKIE)\b/
        $input_as_function = /\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]\n]{1,50}\]\s*\(/
        $preg_eval = /preg_replace\s*\(\s*['"]\/[^'"\n]{0,200}\/[a-z]*e[a-z]*['"]/ nocase
    condition:
        any of them
}

rule AWS_Access_Key
{
    meta:
        description = "Hardcoded AWS access key ID (starts with AKIA or ASIA)"
        severity = "high"
    strings:
        $key = /\b(AKIA|ASIA)[0-9A-Z]{16}\b/
    condition:
        $key
}

rule Private_Key
{
    meta:
        description = "Hardcoded private key (PEM or OpenSSH format)"
        severity = "critical"
    strings:
        $pem = /-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY( BLOCK)?-----/
    condition:
        $pem
}

rule Google_API_Key
{
    meta:
        description = "Hardcoded Google API key (starts with AIza)"
        severity = "high"
    strings:
        $key = /\bAIza[0-9A-Za-z_\-]{35}/
    condition:
        $key
}

rule Anthropic_API_Key
{
    meta:
        description = "Hardcoded Anthropic API key (starts with sk-ant-)"
        severity = "critical"
    strings:
        $key = /\bsk-ant-[A-Za-z0-9_\-]{20,}/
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
