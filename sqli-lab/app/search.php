<?php require_once __DIR__ . '/header.php'; ?>

<h2 style="margin-bottom: 1rem;">Recherche de produits</h2>

<form class="search-form" action="search.php" method="GET" style="max-width: 100%; margin-bottom: 2rem;">
    <input type="text" name="q" placeholder="Rechercher un produit..." value="<?= isset($_GET['q']) ? htmlspecialchars($_GET['q']) : '' ?>">
    <button type="submit">Rechercher</button>
</form>

<?php if (isset($_GET['q']) && $_GET['q'] !== ''): ?>
    <p style="margin-bottom: 1rem; color: #7f8c8d;">
        Résultats pour : <strong><?= htmlspecialchars($_GET['q']) ?></strong>
    </p>

    <div class="grid">
    <?php
    $search = $_GET['q'];

    // !! SQL INJECTION VULNERABILITY HERE !!
    $sql = "SELECT * FROM products WHERE name LIKE '%$search%' OR description LIKE '%$search%' OR category LIKE '%$search%'";
    $result = $pdo->query($sql);

    $count = 0;
    while ($row = $result->fetch()) {
        $count++;
    ?>
        <div class="product-card">
            <div>
                <h3><?= htmlspecialchars($row['name']) ?></h3>
                <p class="desc"><?= htmlspecialchars($row['description']) ?></p>
                <span class="cat"><?= htmlspecialchars($row['category']) ?></span>
                <span style="margin-left: 0.5rem; font-size: 0.85rem; color: #95a5a6;">Stock: <?= $row['stock'] ?></span>
            </div>
            <span class="price"><?= number_format($row['price'], 2) ?> €</span>
        </div>
    <?php } ?>
    </div>

    <p style="color: #7f8c8d; margin-top: 1rem;"><?= $count ?> produit(s) trouvé(s)</p>

<?php else: ?>
    <p style="color: #7f8c8d;">Utilisez la barre de recherche ci-dessus pour trouver des produits.</p>
<?php endif; ?>

<?php require_once __DIR__ . '/footer.php'; ?>
