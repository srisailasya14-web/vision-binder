CREATE DATABASE IF NOT EXISTS vision_binder
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE vision_binder;

CREATE TABLE IF NOT EXISTS users (
  id VARCHAR(36) NOT NULL,
  email VARCHAR(254) NOT NULL,
  salt VARCHAR(24) NOT NULL,
  password_hash VARCHAR(88) NOT NULL,
  created_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY users_email_unique (email)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS sessions (
  token_hash CHAR(64) NOT NULL,
  user_id VARCHAR(36) NOT NULL,
  expires_at BIGINT NOT NULL,
  PRIMARY KEY (token_hash),
  KEY sessions_user_id (user_id),
  CONSTRAINT sessions_user_fk
    FOREIGN KEY (user_id) REFERENCES users (id)
    ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS user_state (
  user_id VARCHAR(36) NOT NULL,
  state_json LONGTEXT NOT NULL,
  updated_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (user_id),
  CONSTRAINT user_state_user_fk
    FOREIGN KEY (user_id) REFERENCES users (id)
    ON DELETE CASCADE
) ENGINE=InnoDB;
