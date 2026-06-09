<?php $msg = $_GET['msg'] ?? ''; ?>
<!DOCTYPE html><html lang="fr">
<head><meta charset="UTF-8"><title>XSS Réfléchi</title>
<style>body{background:#1a1a2e;color:#e0e0e0;font-family:monospace;margin:2rem;} input,button{padding:8px;background:#16213e;border:1px solid #0f3460;color:#e0e0e0;border-radius:4px;} button{background:#e94560;cursor:pointer;} .msg{border:1px solid #0f3460;padding:1rem;margin-top:1rem;background:#16213e;}</style>
</head><body>
<h2>Message</h2>
<form method="GET"><input type="text" name="msg" placeholder="Votre message" value="<?= htmlspecialchars($msg) ?>"><button type="submit">Envoyer</button></form>
<div class="msg"><strong>Message :</strong> <?= $msg ?></div>
</body></html>
