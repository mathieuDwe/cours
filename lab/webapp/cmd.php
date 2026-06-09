<?php $host = $_GET['host'] ?? ''; ?>
<!DOCTYPE html><html lang="fr">
<head><meta charset="UTF-8"><title>Command Injection</title>
<style>body{background:#1a1a2e;color:#e0e0e0;font-family:monospace;margin:2rem;} input,button{padding:8px;background:#16213e;border:1px solid #0f3460;color:#e0e0e0;border-radius:4px;} button{background:#e94560;cursor:pointer;} pre{background:#0d1117;padding:1rem;border-radius:4px;border:1px solid #0f3460;overflow:auto;}</style>
</head><body>
<h2>Ping</h2>
<form method="GET"><input type="text" name="host" placeholder="127.0.0.1" value="<?= htmlspecialchars($host) ?>"><button type="submit">Ping</button></form>
<?php if ($host): ?><pre><?php
    echo shell_exec("ping -c 2 $host 2>&1");
?></pre><?php endif; ?>
</body></html>
