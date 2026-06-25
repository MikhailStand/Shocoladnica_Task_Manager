import base64
import hashlib
import hmac
import os
from pathlib import Path
from datetime import datetime, timedelta
from typing import Optional
from urllib.parse import urlencode

import uvicorn
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from database import get_db, init_db
from models import Employee, Task, TaskComment, TaskStatusHistory, User

BASE_DIR = Path(__file__).resolve().parent
APP_TITLE = "Шоколадница — контроль поручений"
SECRET_KEY = os.getenv("SECRET_KEY", "study-practice-secret-key-change-me")

ROLE_MANAGER = "manager"
ROLE_ADMIN = "admin"
ROLE_EMPLOYEE = "employee"

STATUS_NEW = "new"
STATUS_IN_WORK = "in_work"
STATUS_DONE = "done"
STATUS_OVERDUE = "overdue"
STATUS_RETURNED = "returned"

PRIORITY_LOW = "low"
PRIORITY_MEDIUM = "medium"
PRIORITY_HIGH = "high"

ROLE_LABELS = {
    ROLE_MANAGER: "Управляющий",
    ROLE_ADMIN: "Администратор смены",
    ROLE_EMPLOYEE: "Сотрудник",
}

STATUS_LABELS = {
    STATUS_NEW: "Новая",
    STATUS_IN_WORK: "В работе",
    STATUS_DONE: "Выполнена",
    STATUS_OVERDUE: "Просрочена",
    STATUS_RETURNED: "Возвращена на доработку",
}

PRIORITY_LABELS = {
    PRIORITY_LOW: "Низкий",
    PRIORITY_MEDIUM: "Средний",
    PRIORITY_HIGH: "Высокий",
}

POSITIONS = [
    "Управляющий",
    "Администратор смены",
    "Бариста",
    "Официант",
    "Кассир",
    "Кухонный персонал",
    "Технический персонал",
]

app = FastAPI(title=APP_TITLE)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "templates")


def make_password_hash(password: str) -> str:
    """Создаёт безопасный хеш пароля на PBKDF2-HMAC-SHA256."""
    salt = os.urandom(16)
    hash_bytes = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return f"{base64.b64encode(salt).decode()}${base64.b64encode(hash_bytes).decode()}"


def verify_password(password: str, password_hash: str) -> bool:
    """Проверяет пароль пользователя."""
    try:
        salt_b64, hash_b64 = password_hash.split("$", 1)
        salt = base64.b64decode(salt_b64)
        expected_hash = base64.b64decode(hash_b64)
        actual_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
        return hmac.compare_digest(actual_hash, expected_hash)
    except Exception:
        return False


def sign_user_id(user_id: int) -> str:
    """Формирует подписанную cookie-сессию вида user_id:signature."""
    payload = str(user_id)
    signature = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}:{signature}"


def verify_session_cookie(cookie_value: Optional[str]) -> Optional[int]:
    """Проверяет cookie-сессию и возвращает id пользователя."""
    if not cookie_value or ":" not in cookie_value:
        return None
    payload, signature = cookie_value.split(":", 1)
    expected_signature = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected_signature):
        return None
    try:
        return int(payload)
    except ValueError:
        return None


def get_current_user(request: Request, db: Session) -> Optional[User]:
    """Возвращает текущего пользователя из cookie или None."""
    user_id = verify_session_cookie(request.cookies.get("session"))
    if not user_id:
        return None
    return db.query(User).options(joinedload(User.employee)).filter(User.id == user_id).first()


def redirect_to_login() -> RedirectResponse:
    return RedirectResponse(url="/login", status_code=303)


def can_manage(user: User) -> bool:
    """Проверяет, может ли пользователь создавать/редактировать сотрудников и любые задачи."""
    return user.role in {ROLE_MANAGER, ROLE_ADMIN}


def can_view_analytics(user: User) -> bool:
    return user.role in {ROLE_MANAGER, ROLE_ADMIN}


def parse_deadline(deadline: str) -> datetime:
    """Преобразует значение datetime-local из HTML-формы в datetime."""
    try:
        return datetime.fromisoformat(deadline)
    except ValueError:
        return datetime.utcnow() + timedelta(hours=1)


def format_datetime(value: Optional[datetime]) -> str:
    if not value:
        return "—"
    return value.strftime("%d.%m.%Y %H:%M")


def datetime_input_value(value: Optional[datetime]) -> str:
    if not value:
        return ""
    return value.strftime("%Y-%m-%dT%H:%M")


def add_status_history(db: Session, task: Task, old_status: Optional[str], new_status: str, changed_by: Optional[int]) -> None:
    history = TaskStatusHistory(
        task_id=task.id,
        old_status=old_status,
        new_status=new_status,
        changed_by=changed_by,
    )
    db.add(history)


def mark_overdue_tasks(db: Session) -> None:
    """Автоматически переводит невыполненные задачи с истёкшим сроком в статус 'Просрочена'."""
    now = datetime.utcnow()
    tasks = (
        db.query(Task)
        .filter(Task.deadline < now)
        .filter(Task.status.in_([STATUS_NEW, STATUS_IN_WORK]))
        .all()
    )
    if not tasks:
        return
    for task in tasks:
        old_status = task.status
        task.status = STATUS_OVERDUE
        add_status_history(db, task, old_status, STATUS_OVERDUE, None)
    db.commit()


def task_query_for_user(db: Session, user: User):
    """Базовый запрос задач с учётом роли пользователя."""
    query = db.query(Task).options(
        joinedload(Task.assignee),
        joinedload(Task.creator),
        joinedload(Task.comments).joinedload(TaskComment.user),
        joinedload(Task.status_history).joinedload(TaskStatusHistory.changed_by_user),
    )
    if user.role == ROLE_EMPLOYEE:
        if not user.employee_id:
            return query.filter(Task.id == -1)
        return query.filter(Task.assignee_id == user.employee_id)
    return query


def get_template_context(request: Request, user: User, **kwargs):
    """Общий контекст для HTML-шаблонов."""
    context = {
        "request": request,
        "app_title": APP_TITLE,
        "user": user,
        "role_labels": ROLE_LABELS,
        "status_labels": STATUS_LABELS,
        "priority_labels": PRIORITY_LABELS,
        "positions": POSITIONS,
        "can_manage": can_manage(user),
        "can_view_analytics": can_view_analytics(user),
        "format_datetime": format_datetime,
        "datetime_input_value": datetime_input_value,
        "now_input": datetime_input_value(datetime.utcnow() + timedelta(hours=2)),
    }
    context.update(kwargs)
    return context


def seed_database(db: Session) -> None:
    """Заполняет базу тестовыми данными при первом запуске."""
    if db.query(User).first():
        return

    employees = [
        Employee(full_name="Анна Смирнова", position="Управляющий", phone="+7 900 111-11-11", email="manager@shoko.local"),
        Employee(full_name="Игорь Петров", position="Администратор смены", phone="+7 900 222-22-22", email="admin@shoko.local"),
        Employee(full_name="Мария Иванова", position="Бариста", phone="+7 900 333-33-33", email="barista@shoko.local"),
        Employee(full_name="Дмитрий Соколов", position="Официант", phone="+7 900 444-44-44", email="waiter@shoko.local"),
        Employee(full_name="Ольга Кузнецова", position="Кассир", phone="+7 900 555-55-55", email="cashier@shoko.local"),
        Employee(full_name="Сергей Морозов", position="Кухонный персонал", phone="+7 900 666-66-66", email="kitchen@shoko.local"),
    ]
    db.add_all(employees)
    db.commit()

    users = [
        User(username="manager", password_hash=make_password_hash("manager123"), role=ROLE_MANAGER, employee_id=employees[0].id),
        User(username="admin", password_hash=make_password_hash("admin123"), role=ROLE_ADMIN, employee_id=employees[1].id),
        User(username="barista", password_hash=make_password_hash("barista123"), role=ROLE_EMPLOYEE, employee_id=employees[2].id),
        User(username="waiter", password_hash=make_password_hash("waiter123"), role=ROLE_EMPLOYEE, employee_id=employees[3].id),
    ]
    db.add_all(users)
    db.commit()

    tasks = [
        Task(
            title="Подготовить зал к утренней смене",
            description="Проверить чистоту столов, расстановку стульев и наличие салфеток.",
            status=STATUS_IN_WORK,
            priority=PRIORITY_HIGH,
            deadline=datetime.utcnow() + timedelta(hours=3),
            creator_id=users[0].id,
            assignee_id=employees[3].id,
        ),
        Task(
            title="Пополнить витрину десертами",
            description="Проверить наличие чизкейков, эклеров и фирменных десертов.",
            status=STATUS_NEW,
            priority=PRIORITY_MEDIUM,
            deadline=datetime.utcnow() + timedelta(hours=5),
            creator_id=users[1].id,
            assignee_id=employees[2].id,
        ),
        Task(
            title="Проверить остатки стаканов и крышек",
            description="Посчитать расходники и передать информацию администратору смены.",
            status=STATUS_DONE,
            priority=PRIORITY_LOW,
            deadline=datetime.utcnow() - timedelta(hours=2),
            creator_id=users[1].id,
            assignee_id=employees[4].id,
        ),
        Task(
            title="Передать информацию следующей смене",
            description="Зафиксировать проблемные позиции и комментарии по поставке.",
            status=STATUS_NEW,
            priority=PRIORITY_HIGH,
            deadline=datetime.utcnow() - timedelta(hours=1),
            creator_id=users[0].id,
            assignee_id=employees[1].id,
        ),
    ]
    db.add_all(tasks)
    db.commit()

    for task in tasks:
        add_status_history(db, task, None, task.status, task.creator_id)
    db.commit()


@app.on_event("startup")
def on_startup() -> None:
    init_db()
    db = next(get_db())
    try:
        seed_database(db)
        mark_overdue_tasks(db)
    finally:
        db.close()


@app.get("/", response_class=HTMLResponse)
def root(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user:
        return redirect_to_login()
    return RedirectResponse(url="/dashboard", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if user:
        return RedirectResponse(url="/dashboard", status_code=303)
    return templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "app_title": APP_TITLE,
            "error": request.query_params.get("error"),
        },
    )


@app.post("/login")
def login(username: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == username.strip()).first()
    if not user or not verify_password(password, user.password_hash):
        return RedirectResponse(url="/login?error=Неверный логин или пароль", status_code=303)

    response = RedirectResponse(url="/dashboard", status_code=303)
    response.set_cookie(
        key="session",
        value=sign_user_id(user.id),
        httponly=True,
        samesite="lax",
        max_age=60 * 60 * 8,
    )
    return response


@app.get("/logout")
def logout():
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie("session")
    return response


@app.get("/auth/me")
def auth_me(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "role_label": ROLE_LABELS.get(user.role, user.role),
        "employee": user.employee.full_name if user.employee else None,
    }


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user:
        return redirect_to_login()
    mark_overdue_tasks(db)

    tasks = task_query_for_user(db, user).order_by(Task.deadline.asc()).limit(8).all()
    total_tasks = task_query_for_user(db, user).count()
    completed_tasks = task_query_for_user(db, user).filter(Task.status == STATUS_DONE).count()
    in_work_tasks = task_query_for_user(db, user).filter(Task.status == STATUS_IN_WORK).count()
    overdue_tasks = task_query_for_user(db, user).filter(Task.status == STATUS_OVERDUE).count()
    completion_percent = round((completed_tasks / total_tasks) * 100, 1) if total_tasks else 0

    return templates.TemplateResponse(
        "dashboard.html",
        get_template_context(
            request,
            user,
            tasks=tasks,
            metrics={
                "total": total_tasks,
                "done": completed_tasks,
                "in_work": in_work_tasks,
                "overdue": overdue_tasks,
                "completion_percent": completion_percent,
            },
        ),
    )


@app.get("/employees", response_class=HTMLResponse)
def employees_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user:
        return redirect_to_login()
    if not can_manage(user):
        return RedirectResponse(url="/dashboard?error=Нет доступа", status_code=303)

    employees = db.query(Employee).order_by(Employee.is_active.desc(), Employee.full_name.asc()).all()
    users = db.query(User).options(joinedload(User.employee)).all()
    return templates.TemplateResponse(
        "employees.html",
        get_template_context(request, user, employees=employees, users=users, message=request.query_params.get("message")),
    )


@app.post("/employees/create")
def create_employee(
    request: Request,
    full_name: str = Form(...),
    position: str = Form(...),
    phone: str = Form(""),
    email: str = Form(""),
    username: str = Form(""),
    password: str = Form(""),
    role: str = Form(ROLE_EMPLOYEE),
    db: Session = Depends(get_db),
):
    user = get_current_user(request, db)
    if not user or not can_manage(user):
        return redirect_to_login()

    employee = Employee(
        full_name=full_name.strip(),
        position=position.strip(),
        phone=phone.strip(),
        email=email.strip(),
        is_active=True,
    )
    db.add(employee)
    db.commit()
    db.refresh(employee)

    username = username.strip()
    if username and password:
        existing = db.query(User).filter(User.username == username).first()
        if not existing:
            new_user = User(
                username=username,
                password_hash=make_password_hash(password),
                role=role,
                employee_id=employee.id,
            )
            db.add(new_user)
            db.commit()

    return RedirectResponse(url="/employees?message=Сотрудник добавлен", status_code=303)


@app.post("/employees/{employee_id}/update")
def update_employee(
    employee_id: int,
    request: Request,
    full_name: str = Form(...),
    position: str = Form(...),
    phone: str = Form(""),
    email: str = Form(""),
    is_active: Optional[str] = Form(None),
    db: Session = Depends(get_db),
):
    user = get_current_user(request, db)
    if not user or not can_manage(user):
        return redirect_to_login()

    employee = db.query(Employee).filter(Employee.id == employee_id).first()
    if not employee:
        return RedirectResponse(url="/employees?message=Сотрудник не найден", status_code=303)

    employee.full_name = full_name.strip()
    employee.position = position.strip()
    employee.phone = phone.strip()
    employee.email = email.strip()
    employee.is_active = is_active == "on"
    db.commit()

    return RedirectResponse(url="/employees?message=Сотрудник обновлён", status_code=303)


@app.post("/employees/{employee_id}/delete")
def delete_employee(employee_id: int, request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user or not can_manage(user):
        return redirect_to_login()

    employee = db.query(Employee).filter(Employee.id == employee_id).first()
    if employee:
        # Для учебного проекта безопаснее не удалять физически, а архивировать,
        # чтобы не ломать связи с задачами и историей.
        employee.is_active = False
        db.commit()
    return RedirectResponse(url="/employees?message=Сотрудник архивирован", status_code=303)


@app.get("/tasks", response_class=HTMLResponse)
def tasks_page(
    request: Request,
    status: str = "",
    assignee_id: str = "",
    priority: str = "",
    deadline: str = "",
    db: Session = Depends(get_db),
):
    user = get_current_user(request, db)
    if not user:
        return redirect_to_login()
    mark_overdue_tasks(db)

    query = task_query_for_user(db, user)
    if status:
        query = query.filter(Task.status == status)
    if priority:
        query = query.filter(Task.priority == priority)
    if assignee_id and assignee_id.isdigit() and user.role != ROLE_EMPLOYEE:
        query = query.filter(Task.assignee_id == int(assignee_id))
    if deadline == "today":
        today = datetime.utcnow().date()
        query = query.filter(func.date(Task.deadline) == today)
    elif deadline == "overdue":
        query = query.filter(Task.status == STATUS_OVERDUE)

    tasks = query.order_by(Task.deadline.asc()).all()
    employees = db.query(Employee).filter(Employee.is_active.is_(True)).order_by(Employee.full_name.asc()).all()

    return templates.TemplateResponse(
        "tasks.html",
        get_template_context(
            request,
            user,
            tasks=tasks,
            employees=employees,
            filters={"status": status, "assignee_id": assignee_id, "priority": priority, "deadline": deadline},
            message=request.query_params.get("message"),
        ),
    )


@app.post("/tasks/create")
def create_task(
    request: Request,
    title: str = Form(...),
    description: str = Form(""),
    priority: str = Form(PRIORITY_MEDIUM),
    deadline: str = Form(...),
    assignee_id: int = Form(...),
    db: Session = Depends(get_db),
):
    user = get_current_user(request, db)
    if not user or not can_manage(user):
        return redirect_to_login()

    task = Task(
        title=title.strip(),
        description=description.strip(),
        priority=priority,
        deadline=parse_deadline(deadline),
        assignee_id=assignee_id,
        creator_id=user.id,
        status=STATUS_NEW,
    )
    db.add(task)
    db.commit()
    db.refresh(task)
    add_status_history(db, task, None, STATUS_NEW, user.id)
    db.commit()

    return RedirectResponse(url="/tasks?message=Задача создана", status_code=303)


@app.post("/tasks/{task_id}/update")
def update_task(
    task_id: int,
    request: Request,
    title: str = Form(...),
    description: str = Form(""),
    priority: str = Form(PRIORITY_MEDIUM),
    deadline: str = Form(...),
    assignee_id: int = Form(...),
    db: Session = Depends(get_db),
):
    user = get_current_user(request, db)
    if not user or not can_manage(user):
        return redirect_to_login()

    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        return RedirectResponse(url="/tasks?message=Задача не найдена", status_code=303)

    task.title = title.strip()
    task.description = description.strip()
    task.priority = priority
    task.deadline = parse_deadline(deadline)
    task.assignee_id = assignee_id
    db.commit()

    return RedirectResponse(url="/tasks?message=Задача обновлена", status_code=303)


@app.post("/tasks/{task_id}/status")
def update_task_status(
    task_id: int,
    request: Request,
    new_status: str = Form(...),
    db: Session = Depends(get_db),
):
    user = get_current_user(request, db)
    if not user:
        return redirect_to_login()

    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        return RedirectResponse(url="/tasks?message=Задача не найдена", status_code=303)

    if user.role == ROLE_EMPLOYEE and task.assignee_id != user.employee_id:
        return RedirectResponse(url="/tasks?message=Можно менять только свои задачи", status_code=303)

    allowed_statuses = {STATUS_IN_WORK, STATUS_DONE}
    if can_manage(user):
        allowed_statuses = {STATUS_NEW, STATUS_IN_WORK, STATUS_DONE, STATUS_OVERDUE, STATUS_RETURNED}

    if new_status not in allowed_statuses:
        return RedirectResponse(url="/tasks?message=Недоступный статус", status_code=303)

    old_status = task.status
    task.status = new_status
    add_status_history(db, task, old_status, new_status, user.id)
    db.commit()

    return RedirectResponse(url="/tasks?message=Статус изменён", status_code=303)


@app.post("/tasks/{task_id}/comment")
def add_task_comment(
    task_id: int,
    request: Request,
    text: str = Form(...),
    db: Session = Depends(get_db),
):
    user = get_current_user(request, db)
    if not user:
        return redirect_to_login()

    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        return RedirectResponse(url="/tasks?message=Задача не найдена", status_code=303)

    if user.role == ROLE_EMPLOYEE and task.assignee_id != user.employee_id:
        return RedirectResponse(url="/tasks?message=Нет доступа к задаче", status_code=303)

    if text.strip():
        db.add(TaskComment(task_id=task.id, user_id=user.id, text=text.strip()))
        db.commit()

    return RedirectResponse(url="/tasks?message=Комментарий добавлен", status_code=303)


@app.post("/tasks/{task_id}/delete")
def delete_task(task_id: int, request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user or not can_manage(user):
        return redirect_to_login()

    task = db.query(Task).filter(Task.id == task_id).first()
    if task:
        db.delete(task)
        db.commit()
    return RedirectResponse(url="/tasks?message=Задача удалена", status_code=303)


@app.get("/analytics", response_class=HTMLResponse)
def analytics_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user:
        return redirect_to_login()
    if not can_view_analytics(user):
        return RedirectResponse(url="/dashboard?error=Нет доступа", status_code=303)
    mark_overdue_tasks(db)

    total_tasks = db.query(Task).count()
    done_tasks = db.query(Task).filter(Task.status == STATUS_DONE).count()
    in_work_tasks = db.query(Task).filter(Task.status == STATUS_IN_WORK).count()
    overdue_tasks = db.query(Task).filter(Task.status == STATUS_OVERDUE).count()
    returned_tasks = db.query(Task).filter(Task.status == STATUS_RETURNED).count()
    new_tasks = db.query(Task).filter(Task.status == STATUS_NEW).count()
    completion_percent = round((done_tasks / total_tasks) * 100, 1) if total_tasks else 0

    rating = (
        db.query(Employee, func.count(Task.id).label("done_count"))
        .outerjoin(Task, (Task.assignee_id == Employee.id) & (Task.status == STATUS_DONE))
        .group_by(Employee.id)
        .order_by(func.count(Task.id).desc(), Employee.full_name.asc())
        .all()
    )

    return templates.TemplateResponse(
        "analytics.html",
        get_template_context(
            request,
            user,
            summary={
                "total": total_tasks,
                "done": done_tasks,
                "in_work": in_work_tasks,
                "overdue": overdue_tasks,
                "returned": returned_tasks,
                "new": new_tasks,
                "completion_percent": completion_percent,
            },
            rating=rating,
        ),
    )


@app.get("/analytics/summary")
def analytics_summary(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user or not can_view_analytics(user):
        raise HTTPException(status_code=403, detail="Forbidden")
    mark_overdue_tasks(db)
    total_tasks = db.query(Task).count()
    done_tasks = db.query(Task).filter(Task.status == STATUS_DONE).count()
    return {
        "total_tasks": total_tasks,
        "done_tasks": done_tasks,
        "in_work_tasks": db.query(Task).filter(Task.status == STATUS_IN_WORK).count(),
        "overdue_tasks": db.query(Task).filter(Task.status == STATUS_OVERDUE).count(),
        "completion_percent": round((done_tasks / total_tasks) * 100, 1) if total_tasks else 0,
    }


@app.get("/analytics/employees-rating")
def employees_rating(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user or not can_view_analytics(user):
        raise HTTPException(status_code=403, detail="Forbidden")
    rating = (
        db.query(Employee.full_name, func.count(Task.id).label("done_count"))
        .outerjoin(Task, (Task.assignee_id == Employee.id) & (Task.status == STATUS_DONE))
        .group_by(Employee.id)
        .order_by(func.count(Task.id).desc(), Employee.full_name.asc())
        .all()
    )
    return [{"employee": row.full_name, "done_tasks": row.done_count} for row in rating]


if __name__ == "__main__":
    print("Запуск проекта: Шоколадница — контроль поручений")
    print("Открой в браузере: http://127.0.0.1:8000")
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
