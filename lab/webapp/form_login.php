<?php
session_start();
$host = 'db'; $dbname = 'shop'; $user = 'shopuser'; $pass = 'shoppass';
try { $pdo = new PDO("mysql:host=$host;dbname=$dbname;charset=utf8mb4", $user, $pass, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]); } catch (PDOException $e) { die("Erreur de connexion : " . $e->getMessage()); }

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = $_POST['username'];
    $password = md5($_POST['password']);
    $sql = "SELECT * FROM users WHERE username = '$username' AND password = '$password'";
    try {
        $result = $pdo->query($sql);
        $user = $result->fetch();
        if ($user) {
            echo '<div class="success">Connexion réussie ! Bienvenue ' . htmlspecialchars($user['username']) . '</div>';
        } else {
            $error = "Identifiants invalides.";
        }
    } catch (Exception $e) {
        $error = "Erreur SQL : " . $e->getMessage();
    }
}
?>
<!DOCTYPE html>
<html lang="fr">
<head><meta charset="UTF-8"><title>Form Login SQLi</title><style>
body{background:#1a1a2e;color:#e0e0e0;font-family:monospace;display:flex;justify-content:center;align-items:center;height:100vh;}
form{background:#16213e;padding:2rem;border-radius:8px;border:1px solid #0f3460;width:320px;}
input{width:100%;padding:8px;margin:8px 0;background:#0f3460;border:1px solid #1a1a5e;color:#e0e0e0;border-radius:4px;}
button{width:100%;padding:10px;background:#e94560;color:#fff;border:none;border-radius:4px;cursor:pointer;}
.error{color:#e94560;margin-bottom:1rem;}
.success{color:#4ecca3;margin-bottom:1rem;}
h2{text-align:center;color:#4ecca3;}
</style></head><body>
<form method="POST"><h2>Connexion</h2>
<?php if ($error): ?><div class="error"><?= $error ?></div><?php endif; ?>
<label>Nom</label><input type="text" name="username" required>
<label>Mot de passe</label><input type="password" name="password">
<button type="submit">Se connecter</button>
</form></body></html>
