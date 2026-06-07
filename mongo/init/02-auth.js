// Create users collection for JWT authentication
db = db.getSiblingDB(process.env.MONGO_INITDB_DATABASE || "network_lab");
db.createCollection("users");
db.users.createIndex({ username: 1 }, { unique: true });
print("Auth: users collection created with unique index on username");
