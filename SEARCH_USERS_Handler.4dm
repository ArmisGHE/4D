// =============================================================================
// SEARCH_USERS_Handler - Project Method
// FOR SECURITY TESTING ONLY - Contains intentional vulnerabilities
//
// Vulnerabilities:
//   - SQL/query injection via WEB GET VARIABLES (CWE-89)
//   - Reflected XSS - user input in WEB SEND TEXT without escaping (CWE-79)
//   - All records returned with no pagination or access control (CWE-285)
//   - Sensitive fields (Password, CreditCard) included in output (CWE-200)
// =============================================================================

var $names : Text
var $values : Text
var $searchTerm : Text
var $result : Text
var $i : Integer

ARRAY TEXT($arrNames; 0)
ARRAY TEXT($arrValues; 0)

// Get form variables from the HTTP request
WEB GET VARIABLES($arrNames; $arrValues)

// Find the search parameter
$i:=Find in array($arrNames; "q")
If ($i>0)
    $searchTerm:=$arrValues{$i}
Else
    $searchTerm:=""
End if

// VULNERABILITY: Reflected XSS - search term echoed back unescaped (CWE-79)
$result:="<html><body><h1>Search results for: "+$searchTerm+"</h1>"

// VULNERABILITY: Direct string interpolation into QUERY - injectable (CWE-89)
// Attacker can inject: ") | ([Users]IsAdmin = True
var $queryStr : Text
$queryStr:="[Users]LastName = \""+$searchTerm+"\""
QUERY([Users]; Formula($queryStr))

// VULNERABILITY: No access control - returns all matching records including admins (CWE-285)
// VULNERABILITY: Sensitive fields included in output (CWE-200)
$result:=$result+"<table><tr><th>ID</th><th>Name</th><th>Email</th><th>Password Hash</th><th>Credit Card</th></tr>"

While (Not(End selection([Users])))
    // VULNERABILITY: Password hash and credit card exposed in response (CWE-200)
    $result:=$result+"<tr>"
    $result:=$result+"<td>"+String([Users]ID)+"</td>"
    $result:=$result+"<td>"+[Users]FirstName+" "+[Users]LastName+"</td>"
    $result:=$result+"<td>"+[Users]Email+"</td>"
    $result:=$result+"<td>"+[Users]PasswordHash+"</td>"  // exposes hash
    $result:=$result+"<td>"+[Users]CreditCardNumber+"</td>"  // exposes PAN
    $result:=$result+"</tr>"
    NEXT RECORD([Users])
End while

$result:=$result+"</table></body></html>"

// VULNERABILITY: WEB SEND TEXT with unescaped user input (CWE-79)
WEB SEND TEXT($result; "text/html")
