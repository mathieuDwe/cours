<?php
$host = 'db'; $dbname = 'shop'; $user = 'shopuser'; $pass = 'shoppass';
try { $pdo = new PDO("mysql:host=$host;dbname=$dbname;charset=utf8mb4", $user, $pass, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]); } catch (PDOException $e) { die("Erreur de connexion"); }
?><!DOCTYPE html><html lang="fr">
<head><meta charset="UTF-8"><title>Produits</title>
<style>body{background:#1a1a2e;color:#e0e0e0;font-family:monospace;margin:2rem;}
table{width:100%;border-collapse:collapse;margin-top:1rem;}
th,td{padding:8px;text-align:left;border-bottom:1px solid #0f3460;}
th{background:#16213e;color:#4ecca3;} a{color:#4ecca3;}
input{padding:8px;background:#16213e;border:1px solid #0f3460;color:#e0e0e0;border-radius:4px;}
button{padding:8px 16px;background:#e94560;border:none;color:#fff;border-radius:4px;cursor:pointer;}</style></head><body>
<h2>Fiche Produit</h2>
<form method="GET"><input type="text" name="id" placeholder="ID produit" value="<?=$_GET['id']??''?>">
<button type="submit">Voir</button></form>
<?php
if (isset($_GET['id']) && $_GET['id'] !== '') {
    $id = $_GET['id'];
    // !! SQL INJECTION !!
    $sql = "SELECT id, name, description, price FROM products WHERE id = $id";
    try {
        echo "<table><tr><th>ID</th><th>Nom</th><th>Description</th><th>Prix</th></tr>";
        foreach ($pdo->query($sql) as $row) {
            echo "<tr><td>" . $row['id'] . "</td><td>" . $row['name'] . "</td><td>" . $row['description'] . "</td><td>" . $row['price'] . "€</td></tr>";
        }
        echo "</table>";
    } catch (Exception $e) {
        echo "<p style='color:#e94560;'>SQL Error: " . $e->getMessage() . "</p>";
    }
}
?></body></html>
