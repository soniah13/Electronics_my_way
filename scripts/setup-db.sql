-- One-time local setup for Electronics My Way (PostgreSQL 18, port 5434).
-- Run as the postgres superuser. Replace CHANGE_ME below before running,
-- and use the SAME password in DATABASE_URL in your .env file.

CREATE USER emw WITH PASSWORD 'CHANGE_ME';
CREATE DATABASE emw OWNER emw;
