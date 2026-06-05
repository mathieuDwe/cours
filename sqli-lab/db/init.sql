CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    password VARCHAR(64) NOT NULL,
    email VARCHAR(100),
    role VARCHAR(20) DEFAULT 'user'
);

CREATE TABLE products (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    description TEXT,
    price DECIMAL(10, 2) NOT NULL,
    category VARCHAR(50),
    stock INT DEFAULT 0
);

CREATE TABLE orders (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT,
    product_id INT,
    quantity INT,
    order_date DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (product_id) REFERENCES products(id)
);

CREATE TABLE sessions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT,
    token VARCHAR(128),
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

INSERT INTO users (username, password, email, role) VALUES
('admin', '5f4dcc3b5aa765d61d8327deb882cf99', 'admin@acme-corp.com', 'admin'),
('j.doe', 'e10adc3949ba59abbe56e057f20f883e', 'john.doe@email.com', 'user'),
('s.smith', '25d55ad283aa400af464c76d713c07ad', 'sarah.smith@email.com', 'user'),
('m.wilson', '827ccb0eea8a706c4c34a16891f84e7b', 'mike.wilson@corp.net', 'user'),
('l.brown', '01cfcd4f6b8770febfb40cb906715822', 'lisa.brown@startup.io', 'user'),
('r.taylor', '670b14728ad9902aecba32e22fa4f6bd', 'robert.taylor@bigcorp.com', 'user'),
('devops', '482c811da5d5b4bc6d497ffa98491e38', 'devops@acme-corp.com', 'admin');

INSERT INTO products (name, description, price, category, stock) VALUES
('Laptop Pro X1', 'Ultrabook 14 pouces, 16 Go RAM, SSD 512 Go, Intel i7', 1299.99, 'Informatique', 42),
('Écran 27" 4K', 'Moniteur UHD 3840x2160, IPS, HDR, USB-C', 449.99, 'Informatique', 28),
('Clavier Mécanique RGB', 'Switch Cherry MX Blue, rétroéclairage RGB personnalisable', 129.99, 'Périphériques', 150),
('Souris Ergonomique', 'Souris verticale sans fil, 6 boutons, batterie rechargeable', 49.99, 'Périphériques', 200),
('Casque Bluetooth ANC', 'Réduction de bruit active, autonomie 30h, micro intégré', 179.99, 'Audio', 75),
('Disque SSD 1 To NVMe', 'Lecture 3500 Mo/s, écriture 3000 Mo/s, M.2 2280', 109.99, 'Stockage', 90),
('Webcam Full HD', '1080p 60fps, autofocus, micro stéréo, privacy shutter', 79.99, 'Périphériques', 60),
('Hub USB-C 7-en-1', 'HDMI 4K, USB-A x3, SD/microSD, PD 100W', 39.99, 'Accessoires', 180),
('Enceinte Bluetooth Portable', 'Son 360°, IPX7 étanche, autonomie 20h', 89.99, 'Audio', 110),
('Câble USB-C Tressé 2m', 'Charge rapide 100W, transfert 10 Gbps, nylon tressé', 19.99, 'Accessoires', 500),
('Station d''accueil Thunderbolt', 'Double 4K, Ethernet 2.5G, USB-A, SD, PD 85W', 299.99, 'Informatique', 25),
('Tapis de souris XXL', '900x400mm, surface micro-texturée, base antidérapante', 29.99, 'Accessoires', 300),
('Bras écran articulé', 'Support VESA 17-32", vérin à gaz, passe-câbles intégré', 69.99, 'Mobilier', 45),
('Lampe de bureau LED', 'Luminosité et température réglables, port USB, minuterie', 54.99, 'Mobilier', 80),
('Sacoche ordinateur 14"', 'Imperéable, compartiments multiples, coque renforcée', 59.99, 'Accessoires', 65);
