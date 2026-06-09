<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<title>Lab Web Vulns — CYBEROS</title>
<style>
body{background:#0a0a0a;color:#00ff41;font-family:monospace;padding:2rem;max-width:800px;margin:auto}
h1{border-bottom:1px solid #00ff41;padding-bottom:0.5rem}
h2{margin-top:2rem;color:#00b4d8}
a{color:#00ff41;text-decoration:none;display:block;margin:0.5rem 0;padding:0.5rem;border:1px solid #333;border-radius:4px}
a:hover{border-color:#00ff41;background:rgba(0,255,65,0.05)}
code{background:#111;padding:0.2rem 0.4rem;border-radius:2px;font-size:0.9rem}
.creds{color:#666;font-size:0.85rem}
</style>
</head>
<body>
<h1>LAB::WEB_VULNS</h1>
<p>Ensemble de pages web vulnérables pour tester les modules de l'application.</p>
<p class="creds">Chaque page expose un type de vulnérabilité différent.</p>

<h2>Vulnérabilités Web</h2>
<a href="xss.php">XSS Réfléchi → xss.php?msg=&lt;script&gt;alert(1)&lt;/script&gt;</a>
<a href="stored_xss.php">XSS Stocké (Guestbook) → laisser un message avec &lt;script&gt;</a>
<a href="lfi.php">Local File Inclusion → lfi.php?file=../../etc/passwd</a>
<a href="cmd.php">Injection de commande → cmd.php?host=127.0.0.1;id</a>
<a href="upload.php">Upload de fichier (non sécurisé)</a>
<a href="form_login.php">Formulaire login (POST bruteforce)</a>

<h2>SQLi (via l'application ACME)</h2>
<a href="../search.php?q=test">Recherche SQLi → search.php?q=' OR 1=1 --</a>
<a href="../products.php?category=Accessoires">Catégorie SQLi → category=' UNION SELECT ...</a>
<a href="../login.php">Login bypass SQLi</a>

<p style="margin-top:3rem;color:#444;font-size:0.8rem">
Ajoutez un nouveau fichier .php dans lab/webapp/ et il sera automatiquement disponible ici.
</p>
</body>
</html>
