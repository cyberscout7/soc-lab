# VAPT station: attack, then find yourself in the SIEM

The target is [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), a deliberately vulnerable shop at
<http://localhost:3000>. It is reachable from your computer only. **Test nothing else**: scanning systems without written
permission is a crime.

1. **Scan.** `nmap -sV -p 3000 localhost`. What does it reveal?
2. **Map.** Browse the shop through Burp Suite and list the API calls it makes.
3. **Test.** Work through the OWASP Top 10. Start with the search box and the login form.
4. **Detect.** In the SIEM, search `location: "/lab-logs/web-access.log"`. Which attacks were seen? Which were not, and why? The
   log holds the address of a request but not its body.
5. **Improve.** Write a rule in `config/wazuh/lab_rules.xml` that catches one you missed, then
   `docker compose restart wazuh.manager` and attack again.
6. **Report** each finding like this:

```
Title        SQL injection in product search
Severity     High (give the CVSS vector)
Where        GET /rest/products/search, parameter q
Steps        numbered, so that a developer can repeat them
Evidence     request, response, screenshot
Impact       what an attacker gains, in business terms
Fix          parameterised queries
Detection    did the SIEM see it, and with which rule?
```
