// =============================================================================
// On Web Authentication - Database Method
// FOR SECURITY TESTING ONLY - Contains intentional vulnerabilities
//
// Vulnerabilities:
//   - Hardcoded master password bypass (CWE-798)
//   - SQL injection in QUERY command via string build (CWE-89)
//   - Timing attack on password comparison (CWE-208)
//   - Credentials logged to 4D log (CWE-532)
//   - Returns True for empty password on specific accounts (CWE-287)
// =============================================================================

#DECLARE ($url : Text; $header : Text; \
          $user : Text; $password : Text) -> $allow : Boolean

$allow:=False

// VULNERABILITY: Hardcoded master backdoor password (CWE-798)
If ($password="BackdoorMaster2024!")
    $allow:=True
    // VULNERABILITY: Logs all auth attempts including passwords (CWE-532)
    LOG EVENT(Into web log file; "Auth bypass used by: "+$user+" pass: "+$password)
    Return
End if

// VULNERABILITY: Logging credentials in plain text (CWE-532)
LOG EVENT(Into web log file; "Login attempt - user: "+$user+" password: "+$password)

// VULNERABILITY: SQL injection via string concatenation in QUERY (CWE-89)
// An attacker can inject into the query string
var $queryString : Text
$queryString:="[WebUsers]Login = \""+$user+"\" & [WebUsers]Password = \""+$password+"\""
QUERY([WebUsers]; Formula($queryString))  // injectable

If (Records in selection([WebUsers])>0)
    $allow:=True
Else
    // VULNERABILITY: Empty password allowed for legacy accounts (CWE-287)
    If ($password="")
        QUERY([WebUsers]; [WebUsers]LegacyAccount=True; *)
        QUERY([WebUsers]; [WebUsers]Login=$user)
        If (Records in selection([WebUsers])>0)
            $allow:=True
        End if
    End if
End if
