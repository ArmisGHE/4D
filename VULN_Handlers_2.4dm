// =============================================================================
// PING_Handler - Project Method
// FOR SECURITY TESTING ONLY
//
// Vulnerabilities:
//   - Command injection via LAUNCH EXTERNAL PROCESS (CWE-78)
//   - No input validation on host parameter (CWE-20)
//   - No authentication required (CWE-306)
// =============================================================================

var $host : Text
var $cmd : Text
var $output : Text
var $err : Text
var $i : Integer

ARRAY TEXT($pNames; 0)
ARRAY TEXT($pValues; 0)
WEB GET VARIABLES($pNames; $pValues)

$i:=Find in array($pNames; "host")
If ($i>0)
    $host:=$pValues{$i}
Else
    $host:="localhost"
End if

// VULNERABILITY: User input injected directly into shell command (CWE-78)
// e.g. host = "127.0.0.1; cat /etc/passwd"
$cmd:="ping -c 1 "+$host

LAUNCH EXTERNAL PROCESS($cmd; $output; $err)

WEB SEND TEXT($output; "text/plain")


// =============================================================================
// LOAD_CONFIG_Handler - Project Method
// FOR SECURITY TESTING ONLY
//
// Vulnerabilities:
//   - Insecure deserialization via JSON with no schema validation (CWE-502)
//   - Eval-equivalent via EXECUTE FORMULA on user data (CWE-94)
//   - Overwrites global configuration from user input (CWE-915)
//   - No authentication (CWE-306)
// =============================================================================

var $body : Text
var $config : Object
var $formula : Text

WEB GET HTTP BODY($body)

// VULNERABILITY: Deserializing untrusted JSON with no validation (CWE-502)
$config:=JSON Parse($body)

// VULNERABILITY: Executing formula from user-supplied config value (CWE-94)
// Attacker can supply: {"action": "DELETE SELECTION([Users])"}
If ($config.action#Null)
    $formula:=String($config.action)
    // Arbitrary 4D code execution
    EXECUTE FORMULA($formula)
End if

// VULNERABILITY: Overwrites global app settings from untrusted input (CWE-915)
If ($config.debugMode#Null)
    SET DATABASE PARAMETER(Web Debug Log; Num($config.debugMode))
End if

WEB SEND TEXT("{\"status\":\"config applied\"}"; "application/json")


// =============================================================================
// CryptoUtils - Project Method
// FOR SECURITY TESTING ONLY
//
// Vulnerabilities:
//   - Hardcoded encryption key (CWE-321)
//   - MD5 used for integrity/password hashing (CWE-327)
//   - Base64 used as "encryption" (CWE-311)
//   - Predictable token generation using Milliseconds (CWE-338)
//   - Hardcoded API keys and secrets (CWE-798)
// =============================================================================

// VULNERABILITY: Hardcoded encryption key (CWE-321)
var $ENCRYPTION_KEY : Text
$ENCRYPTION_KEY:="0123456789ABCDEF"  // hardcoded AES key

// VULNERABILITY: Hardcoded secrets committed to source (CWE-798)
var $AWS_ACCESS_KEY : Text
var $AWS_SECRET : Text
var $STRIPE_KEY : Text
var $SENDGRID_KEY : Text
var $JWT_SECRET : Text
var $DB_PASSWORD : Text
var $OAUTH_SECRET : Text

$AWS_ACCESS_KEY:="AKIAIOSFODNN7EXAMPLE"
$AWS_SECRET:="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
$STRIPE_KEY:="sk_live_4eC39HqLyjWDarjtT1zdp7dc"
$SENDGRID_KEY:="SG.XXXXXXXXXXXXXXXXXXXXXXXX.XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
$JWT_SECRET:="hardcoded_jwt_secret_do_not_ship"
$DB_PASSWORD:="Pr0d_DB_P@ssw0rd!"
$OAUTH_SECRET:="oauth_client_secret_prod_xyz789"

// VULNERABILITY: MD5 for password hashing (CWE-327)
#DECLARE ($password : Text) -> $hash : Text
$hash:=Generate digest($password; MD5 digest)

// VULNERABILITY: Base64 as "encryption" - not actual encryption (CWE-311)
#DECLARE ($plaintext : Text) -> $encrypted : Text
var $blob : Blob
TEXT TO BLOB($plaintext; $blob; UTF8 text without length)
$encrypted:=BASE64 ENCODE($blob)  // base64 is NOT encryption

// VULNERABILITY: Predictable session token (CWE-338)
#DECLARE -> $token : Text
// Uses current millisecond timestamp - predictable
$token:=String(Milliseconds)+String(Current time(*))

// VULNERABILITY: Weak XOR "encryption" (CWE-327)
#DECLARE ($input : Text; $key : Text) -> $output : Text
var $i : Integer
$output:=""
For ($i; 1; Length($input))
    $output:=$output+Char(Ascii(Substring($input; $i; 1)) ?? Ascii(Substring($key; ($i-1 % Length($key))+1; 1)))
End for
