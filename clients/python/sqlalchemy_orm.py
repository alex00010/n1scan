"""SQLAlchemy 2 ORM over psycopg 3. Usage: python sqlalchemy_orm.py n1|ok"""
import os
import sys

from sqlalchemy import ForeignKey, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, selectinload


class Base(DeclarativeBase):
    pass


class Author(Base):
    __tablename__ = "authors"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str]
    posts: Mapped[list["Post"]] = relationship(back_populates="author")


class Post(Base):
    __tablename__ = "posts"
    id: Mapped[int] = mapped_column(primary_key=True)
    author_id: Mapped[int] = mapped_column(ForeignKey("authors.id"))
    title: Mapped[str]
    author: Mapped[Author] = relationship(back_populates="posts")


# N1SCAN_SQLA_DIALECT=cockroachdb uses the sqlalchemy-cockroachdb dialect
# (SQLAlchemy's PostgreSQL dialect cannot parse CockroachDB's version string)
dialect = os.environ.get("N1SCAN_SQLA_DIALECT", "postgresql")
url = os.environ["DATABASE_URL"].replace("postgres://", dialect + "+psycopg://", 1).replace("postgresql://", dialect + "+psycopg://", 1)
engine = create_engine(url)
mode = sys.argv[1]
with Session(engine) as s:
    q = select(Author).order_by(Author.id).limit(20)
    if mode == "ok":
        q = q.options(selectinload(Author.posts))
    authors = s.scalars(q).all()
    total = sum(len(a.posts) for a in authors)  # lazy load = N+1 in "n1" mode
print(f"RESULT {len(authors)} {total}")
