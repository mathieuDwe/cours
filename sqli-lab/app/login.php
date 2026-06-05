<?php
session_start();
require_once __DIR__ . '/config.php';

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = $_POST['username'];
    $password = md5($_POST['password']); // weak hash but realistic

    // !! SQL INJECTION VULNERABILITY HERE !!
    $sql = "SELECT * FROM users WHERE username = '$username' AND password = '$password'";
    $result = $pdo->query($sql);
    $user = $result->fetch();

    if ($user) {
        $_SESSION['user'] = $user;
        header('Location: admin.php');
        exit;
    } else {
        $error = "Identifiants invalides.";
    }
}

require_once __DIR__ . '/header.php';
?>

<div class="login-box">
    <h2>Connexion</h2>

    <?php if ($error): ?>
        <div class="error"><?= $error ?></div>
    <?php endif; ?>

    <form method="POST" action="login.php">
        <label for="username">Nom d'utilisateur</label>
        <input type="text" id="username" name="username" required>

        <label for="password">Mot de passe</label>
        <input type="password" id="password" name="password" required>

        <button type="submit">Se connecter</button>
    </form>
</div>

<?php require_once __DIR__ . '/footer.php'; ?>
