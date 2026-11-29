from django.db import models


class Author(models.Model):
    name = models.TextField()

    class Meta:
        db_table = "authors"
        managed = False


class Post(models.Model):
    author = models.ForeignKey(Author, on_delete=models.DO_NOTHING, related_name="posts")
    title = models.TextField()

    class Meta:
        db_table = "posts"
        managed = False
