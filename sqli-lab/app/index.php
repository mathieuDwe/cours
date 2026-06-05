<?php require_once __DIR__ . '/header.php'; ?>

<div class="hero">
    <h2>Bienvenue chez ACME Store</h2>
    <p>Votre boutique en ligne de matériel informatique professionnel</p>
    <form class="search-form" action="search.php" method="GET">
        <input type="text" name="q" placeholder="Rechercher un produit..." required>
        <button type="submit">Rechercher</button>
    </form>
</div>

<h2 style="margin-bottom: 1rem;">Produits populaires</h2>
<div class="grid">
    <?php
    $stmt = $pdo->query("SELECT * FROM products ORDER BY stock DESC LIMIT 6");
    while ($row = $stmt->fetch()): ?>
    <div class="product-card">
        <div>
            <h3><?= htmlspecialchars($row['name']) ?></h3>
            <p class="desc"><?= htmlspecialchars($row['description']) ?></p>
            <span class="cat"><?= htmlspecialchars($row['category']) ?></span>
        </div>
        <span class="price"><?= number_format($row['price'], 2) ?> €</span>
    </div>
    <?php endwhile; ?>
</div>

<?php require_once __DIR__ . '/footer.php'; ?>
