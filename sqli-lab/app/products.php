<?php require_once __DIR__ . '/header.php'; ?>

<h2 style="margin-bottom: 1rem;">Tous les produits</h2>

<div class="categories">
    <a href="products.php" class="active">Tous</a>
    <?php
    $cats = $pdo->query("SELECT DISTINCT category FROM products ORDER BY category")->fetchAll();
    foreach ($cats as $cat):
        $enc = urlencode($cat['category']);
        echo '<a href="products.php?category=' . $enc . '">' . htmlspecialchars($cat['category']) . '</a>';
    endforeach;
    ?>
</div>

<div class="grid">
    <?php
    $sql = "SELECT * FROM products";
    if (isset($_GET['category']) && !empty($_GET['category'])) {
        $cat = $_GET['category'];
        $sql .= " WHERE category = '$cat'";
    }
    $sql .= " ORDER BY name";
    foreach ($pdo->query($sql) as $row): ?>
    <div class="product-card">
        <div>
            <h3><?= htmlspecialchars($row['name']) ?></h3>
            <p class="desc"><?= htmlspecialchars($row['description']) ?></p>
            <span class="cat"><?= htmlspecialchars($row['category']) ?></span>
            <span style="margin-left: 0.5rem; font-size: 0.85rem; color: #95a5a6;">Stock: <?= $row['stock'] ?></span>
        </div>
        <span class="price"><?= number_format($row['price'], 2) ?> €</span>
    </div>
    <?php endforeach; ?>
</div>

<?php require_once __DIR__ . '/footer.php'; ?>
