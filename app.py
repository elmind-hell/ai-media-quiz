"""Один опрос. Flask обрабатывает страницы, SQLite хранит готовые результаты."""

import csv
import hmac
import io
import json
import os
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from flask import Flask, Response, abort, redirect, render_template, request, session, url_for

ROOT = Path(__file__).resolve().parent
ANSWERS = {"yes": "Да", "no": "Нет"}
TIMEOUT = 24 * 60 * 60  # Через сутки незавершённую попытку можно убрать из памяти.


def create_app():
    app = Flask(__name__)
    password = os.environ.get("ADMIN_PASSWORD", "")
    key = os.environ.get("SECRET_KEY", "")
    if len(password) < 12 or len(key) < 32:
        raise RuntimeError("Задайте ADMIN_PASSWORD (от 12 символов) и SECRET_KEY (от 32 символов).")
    app.config.update(
        SECRET_KEY=key,
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=8192,
    )
    database = Path(os.environ.get("DATABASE_PATH", ROOT / "data" / "quiz.sqlite3"))
    database.parent.mkdir(parents=True, exist_ok=True)
    timezone = ZoneInfo(os.environ.get("QUIZ_TIMEZONE", "Europe/Moscow"))
    questions = json.loads((ROOT / "questions.json").read_text(encoding="utf-8"))
    if len(questions) != 10:
        raise ValueError("В questions.json должно быть ровно 10 вопросов.")

    for question in questions:
        if question["type"] not in {"image", "video", "audio"} or question["correct"] not in ANSWERS:
            raise ValueError("Проверьте type и correct в questions.json.")
        # Относительный путь относится к папке static. Внешний адрес должен быть HTTPS.
        source = question["source"]
        url = urlsplit(source)
        if url.scheme == "https" and url.hostname:
            continue
        elif not url.scheme and not url.netloc and source.startswith("media/") and ".." not in source.split("/"):
            if not (ROOT / "static" / source).is_file():
                raise ValueError(f"Файл не найден: static/{source}")
        else:
            raise ValueError("Для source укажите путь media/… или прямую HTTPS-ссылку.")

    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS results (
                id TEXT PRIMARY KEY,
                completed_at TEXT NOT NULL,
                nickname TEXT NOT NULL,
                answers TEXT NOT NULL
            )
        """)

    # Пока опрос идёт, ответы лежат только в памяти процесса. Браузер получает
    # лишь идентификатор попытки. Один процесс с несколькими потоками подходит
    # для этого приложения. Lock защищает от двойных и одновременных нажатий.
    attempts = {}
    lock = Lock()

    @app.before_request
    def protect_forms():
        # Все формы отправляют токен из подписанной сессии, включая вход администратора.
        if request.method == "POST":
            submitted = request.form.get("csrf", "").encode()
            expected = session.get("csrf", "").encode()
            if not expected or not hmac.compare_digest(submitted, expected):
                abort(400, "Откройте страницу заново и повторите действие.")

    @app.context_processor
    def template_values():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(24)
        return {"csrf": session["csrf"], "total": len(questions), "labels": ANSWERS}

    @app.get("/")
    def home():
        return render_template("quiz.html", screen="home")

    @app.post("/start")
    def start():
        nickname = request.form.get("nickname", "").strip()
        if not 1 <= len(nickname) <= 60:
            return render_template("quiz.html", screen="home", error="Введите ник длиной от 1 до 60 символов."), 400
        attempt_id = secrets.token_urlsafe(24)
        now = monotonic()
        with lock:
            for old_id, old in list(attempts.items()):
                if now - old["touched"] > TIMEOUT:
                    del attempts[old_id]
            attempts.pop(session.get("attempt"), None)
            attempts[attempt_id] = {"nickname": nickname, "answers": [], "touched": now}
        session["attempt"] = attempt_id
        return redirect(url_for("question_page", number=1), code=303)

    @app.route("/question/<int:number>", methods=["GET", "POST"])
    def question_page(number):
        attempt_id = session.get("attempt")
        with lock:
            attempt = attempts.get(attempt_id)
            if attempt is None or monotonic() - attempt["touched"] > TIMEOUT:
                attempts.pop(attempt_id, None)
                return redirect(url_for("home"), code=303)
            attempt["touched"] = monotonic()
            answers = attempt["answers"]
            if not 1 <= number <= min(len(answers) + 1, len(questions)):
                return redirect(url_for("question_page", number=min(len(answers) + 1, len(questions))), code=303)
            question = questions[number - 1]

            if request.method == "POST":
                # Повторная отправка не меняет ответ, который уже зафиксирован.
                if number == len(answers) + 1:
                    choice = request.form.get("answer")
                    if choice not in ANSWERS:
                        abort(400, "Выберите «Да» или «Нет».")
                    record = {
                        "question": question["title"],
                        "answer": ANSWERS[choice],
                        "correct": choice == question["correct"],
                    }
                    if number == len(questions):
                        # Последний ответ и предыдущие девять сохраняются одной записью.
                        # Если запись не удалась, можно повторить отправку десятого ответа.
                        completed = datetime.now(timezone).isoformat(timespec="seconds")
                        with closing(sqlite3.connect(database)) as connection, connection:
                            connection.execute(
                                "INSERT INTO results VALUES (?, ?, ?, ?)",
                                (attempt_id, completed, attempt["nickname"],
                                 json.dumps(answers + [record], ensure_ascii=False)),
                            )
                    answers.append(record)
                return redirect(url_for("question_page", number=number), code=303)

            feedback = answers[number - 1] if number <= len(answers) else None
            score = sum(item["correct"] for item in answers) if number == len(questions) and feedback else None

        return render_template("quiz.html", screen="question", question=question,
                               number=number, feedback=feedback, score=score)

    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login():
        if request.method == "POST":
            entered = request.form.get("password", "")
            if hmac.compare_digest(entered.encode(), password.encode()):
                session["admin"] = True
                session["csrf"] = secrets.token_urlsafe(24)
                return redirect(url_for("stats"), code=303)
            return render_template("admin.html", login=True, error="Неверный пароль."), 401
        return render_template("admin.html", login=True)

    @app.post("/admin/logout")
    def admin_logout():
        session.pop("admin", None)
        session["csrf"] = secrets.token_urlsafe(24)
        return redirect(url_for("admin_login"), code=303)

    def read_results():
        with closing(sqlite3.connect(database)) as connection:
            rows = connection.execute(
                "SELECT completed_at, nickname, answers FROM results ORDER BY completed_at DESC, rowid DESC"
            ).fetchall()
        return [(date, nickname, json.loads(answers)) for date, nickname, answers in rows]

    @app.get("/admin")
    def stats():
        if not session.get("admin"):
            return redirect(url_for("admin_login"))
        return render_template("admin.html", rows=read_results())

    @app.get("/admin/results.csv")
    def export_csv():
        if not session.get("admin"):
            return redirect(url_for("admin_login"))
        # BOM и разделитель «;» рассчитаны на открытие в русскоязычном Excel.
        output = io.StringIO(newline="")
        writer = csv.writer(output, delimiter=";")
        header = ["Дата завершения", "Ник", "Правильных ответов"]
        for number in range(1, len(questions) + 1):
            header.extend([f"Вопрос {number}", f"Ответ {number}"])
        writer.writerow(header)
        for date, nickname, answers in read_results():
            row = [date, spreadsheet_text(nickname), sum(answer["correct"] for answer in answers)]
            for answer in answers:
                row.extend([spreadsheet_text(answer["question"]), answer["answer"]])
            writer.writerow(row)
        return Response("\ufeff" + output.getvalue(), content_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": "attachment; filename=quiz-results.csv"})

    @app.after_request
    def private_responses(response):
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    return app


def spreadsheet_text(value):
    # Ник или заголовок вопроса при открытии CSV должен остаться текстом.
    if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")):
        return "'" + value
    return value


if __name__ == "__main__":
    create_app().run()
