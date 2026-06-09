<?php
$uploadDir = __DIR__ . '/uploads/';
if (!is_dir($uploadDir)) mkdir($uploadDir, 0777, true);
$message = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['file'])) {
    $dest = $uploadDir . basename($_FILES['file']['name']);
    if (move_uploaded_file($_FILES['file']['tmp_name'], $dest)) {
        $message = '<div class="success">Upload réussi : <a href="uploads/' . htmlspecialchars(basename($_FILES['file']['name'])) . '">' . htmlspecialchars(basename($_FILES['file']['name'])) . '</a></div>';
    } else {
        $message = '<div class="error">Échec de l<nowiki>'</nowiki>upload.</div>';
    }
}
?>
<!DOCTYPE html><html lang="fr">
<head><meta charset="UTF-8"><title>File Upload</title>
<style>body{background:#1a1a2e;color:#e0e0e0;font-family:monospace;display:flex;justify-content:center;align-items:center;height:100vh;}
form{background:#16213e;padding:2rem;border-radius:8px;border:1px solid #0f3460;width:400px;text-align:center;}
input[type=file]{margin:1rem 0;color:#e0e0e0;} button{padding:10px 20px;background:#e94560;color:#fff;border:none;border-radius:4px;cursor:pointer;}
.success{color:#4ecca3;margin-bottom:1rem;} .error{color:#e94560;margin-bottom:1rem;} a{color:#4ecca3;}
</style></head><body>
<form method="POST" enctype="multipart/form-data">
<h2>Upload de fichier</h2>
<?= $message ?>
<input type="file" name="file" required><br>
<button type="submit">Uploader</button>
</form></body></html>
