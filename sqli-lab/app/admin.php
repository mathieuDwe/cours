<?php
session_start();

if (!isset($_SESSION['user'])) {
    header('Location: login.php');
    exit;
}

require_once __DIR__ . '/header.php';
?>

<div class="admin-header">
    <h2>Panneau d'administration</h2>
    <a class="logout" href="logout.php">Déconnexion</a>
</div>

<div class="info">
    Connecté en tant que : <strong><?= htmlspecialchars($_SESSION['user']['username']) ?></strong>
    (<?= htmlspecialchars($_SESSION['user']['email']) ?>, rôle: <?= htmlspecialchars($_SESSION['user']['role']) ?>)
</div>

<h3 style="margin: 1.5rem 0 0.5rem;">Produits</h3>
<table>
    <thead>
        <tr><th>ID</th><th>Nom</th><th>Catégorie</th><th>Prix</th><th>Stock</th></tr>
    </thead>
    <tbody>
        <?php
        foreach ($pdo->query("SELECT * FROM products ORDER BY id") as $p): ?>
        <tr>
            <td><?= $p['id'] ?></td>
            <td><?= htmlspecialchars($p['name']) ?></td>
            <td><?= htmlspecialchars($p['category']) ?></td>
            <td><?= number_format($p['price'], 2) ?> €</td>
            <td><?= $p['stock'] ?></td>
        </tr>
        <?php endforeach; ?>
    </tbody>
</table>

<h3 style="margin: 2rem 0 0.5rem;">Utilisateurs</h3>
<table>
    <thead>
        <tr><th>ID</th><th>Nom d'utilisateur</th><th>Email</th><th>Rôle</th></tr>
    </thead>
    <tbody>
        <?php
        foreach ($pdo->query("SELECT id, username, email, role FROM users ORDER BY id") as $u): ?>
        <tr>
            <td><?= $u['id'] ?></td>
            <td><?= htmlspecialchars($u['username']) ?></td>
            <td><?= htmlspecialchars($u['email']) ?></td>
            <td><?= htmlspecialchars($u['role']) ?></td>
        </tr>
        <?php endforeach; ?>
    </tbody>
</table>

<?php require_once __DIR__ . '/footer.php'; ?>
