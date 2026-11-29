-- Demo schema used by the explain tests and the example app.
DROP TABLE IF EXISTS posts, authors;
CREATE TABLE authors (id serial PRIMARY KEY, name text NOT NULL);
CREATE TABLE posts (
  id serial PRIMARY KEY,
  author_id int NOT NULL REFERENCES authors(id),
  title text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO authors (name) SELECT 'author ' || g FROM generate_series(1, 2000) g;
INSERT INTO posts (author_id, title) SELECT (g % 2000) + 1, 'post ' || g FROM generate_series(1, 200000) g;
ANALYZE;
