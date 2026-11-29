-- Extra table for the camelCase index-suggestion test.
CREATE TABLE "Post" (id serial PRIMARY KEY, "authorId" int, title varchar(50));
INSERT INTO "Post" ("authorId", title) SELECT g % 100, 't' || g FROM generate_series(1, 5000) g;
ANALYZE "Post";
