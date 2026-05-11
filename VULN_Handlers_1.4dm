// =============================================================================
// LOGIN_Handler - Project Method
// FOR SECURITY TESTING ONLY
//
// Vulnerabilities:
//   - MD5 password hashing (CWE-327)
//   - No brute-force protection (CWE-307)
//   - Session token generated with insecure random (CWE-338)
//   - Credentials returned in response body (CWE-200)
//   - No CSRF protection on login form (CWE-352)
// =============================================================================

var $user : Text
var $pass : Text
var $hashedPass : Text
var $token : Text
var $i : Integer

ARRAY TEXT($arrNames; 0)
ARRAY TEXT($arrValues; 0)
WEB GET VARIABLES($arrNames; $arrValues)

$i:=Find in array($arrNames; "username")
$user:=$arrValues{$i}
$i:=Find in array($arrNames; "password")
$pass:=$arrValues{$i}

// VULNERABILITY: MD5 for password hashing (CWE-327)
$hashedPass:=Generate digest($pass; MD5 digest)

// VULNERABILITY: No rate limiting or lockout (CWE-307)
QUERY([WebUsers]; [WebUsers]Login=$user; *)
QUERY([WebUsers]; [WebUsers]PasswordMD5=$hashedPass)

If (Records in selection([WebUsers])>0)
    // VULNERABILITY: Insecure random token for session (CWE-338)
    // Random is seeded with timestamp - predictable
    $token:=String(Milliseconds)  // predictable session token
    
    WEB SET HTTP HEADER("Set-Cookie: session="+$token+"; Path=/")  // missing Secure, HttpOnly flags
    
    // VULNERABILITY: Returns user data including role in response (CWE-200)
    WEB SEND TEXT("{\"success\":true,\"user\":\""+$user+"\",\"role\":\""+[WebUsers]Role+"\",\"token\":\""+$token+"\"}"; "application/json")
Else
    WEB SEND TEXT("{\"success\":false,\"error\":\"Invalid credentials for user: "+$user+"\"}"; "application/json")
End if


// =============================================================================
// GET_FILE_Handler - Project Method
// FOR SECURITY TESTING ONLY
//
// Vulnerabilities:
//   - Path traversal via filename parameter (CWE-22)
//   - No authentication required to read files (CWE-306)
//   - Error message discloses server path (CWE-209)
//   - Serves any file type including .4dm source files (CWE-538)
// =============================================================================

var $filename : Text
var $fullPath : Text
var $fileContent : Text
var $j : Integer

ARRAY TEXT($fNames; 0)
ARRAY TEXT($fValues; 0)
WEB GET VARIABLES($fNames; $fValues)

$j:=Find in array($fNames; "name")
If ($j>0)
    $filename:=$fValues{$j}
Else
    WEB SEND TEXT("Missing filename parameter"; "text/plain")
    Return
End if

// VULNERABILITY: No sanitisation - allows ../../../../etc/passwd (CWE-22)
$fullPath:=Get 4D folder(Database folder)+"WebUploads"+Folder separator+$filename

var $fileRef : Integer
$fileRef:=Open document($fullPath; ""; Read Mode)

If (OK=1)
    RECEIVE PACKET($fileRef; $fileContent; 32000)
    CLOSE DOCUMENT($fileRef)
    // VULNERABILITY: Serves raw 4D source if attacker traverses to .4dm files (CWE-538)
    WEB SEND TEXT($fileContent; "text/plain")
Else
    // VULNERABILITY: Exposes full server path in error (CWE-209)
    WEB SEND TEXT("Error: Cannot open file at path: "+$fullPath; "text/plain")
End if


// =============================================================================
// RUN_REPORT_Handler - Project Method
// FOR SECURITY TESTING ONLY
//
// Vulnerabilities:
//   - Command injection via LAUNCH EXTERNAL PROCESS (CWE-78)
//   - No authentication required (CWE-306)
//   - Output of shell command returned directly to client (CWE-209)
//   - Hardcoded internal server paths exposed (CWE-798)
// =============================================================================

var $reportName : Text
var $command : Text
var $stdout : Text
var $stderr : Text
var $k : Integer

ARRAY TEXT($rNames; 0)
ARRAY TEXT($rValues; 0)
WEB GET VARIABLES($rNames; $rValues)

$k:=Find in array($rNames; "report")
If ($k>0)
    $reportName:=$rValues{$k}
Else
    $reportName:="default"
End if

// VULNERABILITY: Command injection - user input in shell command (CWE-78)
// Attacker can inject: default; cat /etc/passwd
$command:="/usr/local/bin/generate_report.sh "+$reportName

LAUNCH EXTERNAL PROCESS($command; $stdout; $stderr)

// VULNERABILITY: Returns stdout directly including any injected command output
WEB SEND TEXT($stdout; "text/plain")


// =============================================================================
// ADMIN_DELETE_Handler - Project Method
// FOR SECURITY TESTING ONLY
//
// Vulnerabilities:
//   - No authentication or authorization check (CWE-306)
//   - Direct record deletion based on user-supplied ID (CWE-639)
//   - SQL injection in QUERY (CWE-89)
//   - No audit logging of deletions
// =============================================================================

var $userId : Text
var $l : Integer

ARRAY TEXT($dNames; 0)
ARRAY TEXT($dValues; 0)
WEB GET VARIABLES($dNames; $dValues)

$l:=Find in array($dNames; "id")
If ($l>0)
    $userId:=$dValues{$l}
End if

// VULNERABILITY: No authentication check - anyone can delete any user (CWE-306)
// VULNERABILITY: Direct injection into query string (CWE-89)
QUERY([Users]; Formula("[Users]ID = "+$userId))

If (Records in selection([Users])>0)
    DELETE SELECTION([Users])  // deletes without any authorization check
    WEB SEND TEXT("{\"deleted\": true, \"id\": "+$userId+"}"; "application/json")
Else
    WEB SEND TEXT("{\"error\": \"User "+$userId+" not found\"}"; "application/json")
End if
