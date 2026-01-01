import mysql from 'mysql2/promise';

const db = mysql.createPool({
  host: 'localhost',
  user: 'root',
  password: 'YoG4ZzRcC',
  database: 'private_app',
});

export default db;
