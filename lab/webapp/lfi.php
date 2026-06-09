<?php $file = $_GET['file'] ?? ''; ?>
<!DOCTYPE html><html lang="fr">
<head><meta charset="UTF-8"><title>LFI</title>
<style>body{background:#1a1a2e;color:#e0e0e0;font-family:monospace;margin:2rem;} input,button{padding:8px;background:#16213e;border:1px solid #0f3460;color:#e0e0e0;border-radius:4px;} button{background:#e94560;cursor:pointer;} pre{background:#0d1117;padding:1rem;border-radius:4px;border:1px solid #0f3460;overflow:auto;}</style>
</head><body>
<h2>Lecteur de fichier</h2>
<form method="GET"><input type="text" name="file" placeholder="/etc/passwd" value="<?= htmlspecialchars($file) ?>"><button type="submit">Lire</button></form>
<?php if ($file): ?><pre><?php
    $content = file_get_contents($file);
    if ($content !== false) echo htmlspecialchars($content);
    else echo "Fichier introuvable: " . htmlspecialchars($file);
?></pre><?php endif; ?>
</body></html>
