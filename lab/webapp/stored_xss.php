<?php
// ═══════════════════════════════════════════════════════
// XSS Stocké (Stored XSS) — Guestbook
// Les messages sont stockés dans un fichier JSON
// ═══════════════════════════════════════════════════════
$dataFile = __DIR__ . '/guestbook_data.json';
$messages = [];

// Charger les messages existants
if (file_exists($dataFile)) {
    $messages = json_decode(file_get_contents($dataFile), true) ?? [];
}

// Ajouter un message
$newMsg = $_POST['message'] ?? '';
if ($newMsg !== '') {
    $messages[] = [
        'date' => date('Y-m-d H:i:s'),
        'author' => $_POST['author'] ?? 'Anonyme',
        'message' => $newMsg,  // ⚠️ Stocké sans échappement
    ];
    file_put_contents($dataFile, json_encode($messages, JSON_PRETTY_PRINT));
    $msg = "Message ajouté ! Rafraîchissez pour voir.";
}
?><!DOCTYPE html>
<html lang="fr">
<head><meta charset="UTF-8"><title>XSS Stocké (Guestbook) — Lab</title>
<style>
body{background:#0a0a0a;color:#00ff41;font-family:monospace;padding:2rem;}
.entry{border:1px solid #333;padding:1rem;margin:0.5rem 0;border-radius:4px}
.date{color:#666;font-size:0.8rem}
input,textarea{background:#111;color:#0f0;border:1px solid #333;padding:5px;width:100%;margin:0.25rem 0}
</style>
</head>
<body>
<h1>Guestbook (XSS Stocké)</h1>
<p style="color:#666">Laissez un message — il sera visible par tous les visiteurs.</p>

<form method="POST">
  <input type="text" name="author" placeholder="Votre nom (ou laissez vide)">
  <textarea name="message" rows="3" placeholder="Votre message..." required></textarea>
  <button type="submit">Envoyer</button>
</form>

<?php if (isset($msg)): ?><p style="color:#0f0"><?= $msg ?></p><?php endif; ?>

<hr>
<h2>Messages</h2>
<?php foreach (array_reverse($messages) as $entry): ?>
<div class="entry">
  <div class="date"><?= htmlspecialchars($entry['date']) ?> — <?= htmlspecialchars($entry['author']) ?></div>
  <!-- ⚠️ VULNÉRABILITÉ : message affiché sans échappement (XSS stocké) -->
  <div><?= $entry['message'] ?></div>
</div>
<?php endforeach; ?>

<?php if (empty($messages)): ?><p style="color:#666">Aucun message pour le moment.</p><?php endif; ?>
</body>
</html>
