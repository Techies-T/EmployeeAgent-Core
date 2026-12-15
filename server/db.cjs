const dbType = process.env.DB_TYPE || 'sqlite';

// M-20 Fail-Closed: Production MUST use PostgreSQL 16 (with FORCE RLS & NOBYPASSRLS), never SQLite
if (process.env.NODE_ENV === 'production' && dbType !== 'postgres') {
    throw new Error(
        `FATAL ZTA DB VIOLATION: Production deployment requires DB_TYPE=postgres (got DB_TYPE='${dbType}'). SQLite is strictly prohibited in production.`
    );
}

let db;

if (dbType === 'postgres') {
    db = require('./db_postgres.cjs');
    console.log('[DB Factory] Loaded PostgreSQL Adapter');
} else {
    db = require('./db_sqlite.cjs');
    console.log('[DB Factory] Loaded SQLite Adapter');
}

module.exports = db;
