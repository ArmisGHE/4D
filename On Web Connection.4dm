// =============================================================================
// On Web Connection - Database Method
// FOR SECURITY TESTING ONLY - Contains intentional vulnerabilities
//
// Vulnerabilities:
//   - No authentication check before routing (CWE-306)
//   - URL parameter passed directly to EXECUTE FORMULA (CWE-94)
//   - Hardcoded credentials used for DB connection (CWE-798)
//   - Information disclosure via error output (CWE-209)
//   - User input reflected directly in WEB SEND TEXT (CWE-79)
// =============================================================================

#DECLARE ($url : Text; $header : Text; $browserIP : Text; \
          $serverIP : Text; $user : Text; $password : Text)

// VULNERABILITY: Hardcoded credentials (CWE-798)
var $adminUser : Text
var $adminPass : Text
$adminUser:="admin"
$adminPass:="Admin1234!"

// VULNERABILITY: Route dispatch with no authentication guard
Case of
    : ($url="/4DACTION/LOGIN")
        LOGIN_Handler
        
    : ($url="/4DACTION/SEARCH_USERS")
        SEARCH_USERS_Handler
        
    : ($url="/4DACTION/GET_FILE")
        GET_FILE_Handler
        
    : ($url="/4DACTION/RUN_REPORT")
        RUN_REPORT_Handler
        
    : ($url="/4DACTION/ADMIN_DELETE")
        // VULNERABILITY: Admin action with no auth check (CWE-306)
        ADMIN_DELETE_Handler
        
    : ($url="/4DACTION/LOAD_CONFIG")
        LOAD_CONFIG_Handler
        
    : ($url="/4DACTION/PING")
        PING_Handler

    Else
        // VULNERABILITY: Reflects raw URL back without escaping (CWE-79)
        WEB SEND TEXT("Unknown action: "+$url; "text/html")
        
End case
