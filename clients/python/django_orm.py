"""Django ORM scenario. Usage: python django_orm.py n1|ok"""
import os
import sys
from urllib.parse import parse_qs, urlparse

import django
from django.conf import settings

u = urlparse(os.environ["DATABASE_URL"])
q = parse_qs(u.query)
settings.configure(
    INSTALLED_APPS=["djapp"],
    DATABASES={
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": u.path.lstrip("/"),
            "USER": u.username,
            "PASSWORD": u.password,
            "HOST": u.hostname,
            "PORT": u.port or 5432,
            "OPTIONS": {"sslmode": q.get("sslmode", ["prefer"])[0]},
        }
    },
    USE_TZ=True,
)
django.setup()
from djapp.models import Author, Post  # noqa: E402

mode = sys.argv[1]
if mode == "n1":
    authors = list(Author.objects.order_by("id")[:20])
    total = sum(len(list(a.posts.all())) for a in authors)
else:
    authors = list(Author.objects.order_by("id").prefetch_related("posts")[:20])
    total = sum(len(a.posts.all()) for a in authors)
print(f"RESULT {len(authors)} {total}")
