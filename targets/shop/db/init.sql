CREATE TABLE users (
    id serial PRIMARY KEY,
    email text UNIQUE NOT NULL,
    salt bytea NOT NULL,
    password_hash bytea NOT NULL
);

CREATE TABLE products (
    id serial PRIMARY KEY,
    name text NOT NULL,
    price_paise integer NOT NULL CHECK (price_paise > 0)
);

CREATE TABLE orders (
    id serial PRIMARY KEY,
    user_id integer NOT NULL REFERENCES users(id),
    product_id integer NOT NULL REFERENCES products(id),
    address text NOT NULL,
    payment_status text NOT NULL
);

INSERT INTO products (name, price_paise) VALUES
    ('Notebook', 12000), ('Water bottle', 45000), ('Backpack', 189900);
