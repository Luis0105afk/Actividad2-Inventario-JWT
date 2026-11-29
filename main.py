
import os
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Annotated

import bcrypt
import jwt
import psycopg2

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, status, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.staticfiles import StaticFiles
from psycopg2.extras import RealDictCursor
from psycopg2.pool import ThreadedConnectionPool
from pydantic import BaseModel


# ==========================================================
# CONFIGURACIÓN GENERAL
# ==========================================================

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")

JWT_SECRET = os.getenv("JWT_SECRET")
JWT_ALGORITHM = "HS256"
JWT_EXPIRATION_MINUTES = 30

if not DATABASE_URL:
    raise RuntimeError(
        "Debes configurar DATABASE_URL en el archivo .env"
    )

if not JWT_SECRET or len(JWT_SECRET) < 32:
    raise RuntimeError(
        "Debes configurar JWT_SECRET con al menos 32 caracteres en .env"
    )


# ==========================================================
# POOL DE CONEXIONES A NEON POSTGRESQL
# ==========================================================

db_pool = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global db_pool

    db_pool = ThreadedConnectionPool(
        1,
        10,
        dsn=DATABASE_URL,
        cursor_factory=RealDictCursor
    )

    try:
        crear_tabla_usuarios()
        yield

    finally:
        if db_pool:
            db_pool.closeall()
            db_pool = None


app = FastAPI(
    title="API de Inventario - Neon Cloud",
    description=(
        "Sistema de inventario con JWT, roles, productos, "
        "categorías, proveedores y movimientos de stock."
    ),
    version="1.2.0",
    lifespan=lifespan
)


# ==========================================================
# CONFIGURACIÓN CORS
# ==========================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


# ==========================================================
# CONEXIÓN A BASE DE DATOS
# ==========================================================

def get_db_connection():
    try:
        return db_pool.getconn()

    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error al obtener conexión del pool: {str(e)}"
        )


def release_db_connection(conn):
    if conn:
        db_pool.putconn(conn)


# ==========================================================
# CREACIÓN DE TABLA DE USUARIOS
# ==========================================================

def crear_tabla_usuarios():
    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS usuarios_inventario (
                    id_usuario SERIAL PRIMARY KEY,
                    username VARCHAR(100) UNIQUE NOT NULL,
                    password_hash VARCHAR(255) NOT NULL,
                    rol VARCHAR(20) NOT NULL
                        CHECK (
                            rol IN (
                                'administrador',
                                'almacenista'
                            )
                        )
                );
            """)

        conn.commit()

        print(
            "Tabla de usuarios de inventario "
            "verificada correctamente."
        )

    except Exception:
        conn.rollback()
        raise

    finally:
        release_db_connection(conn)


# ==========================================================
# MODELOS PYDANTIC
# ==========================================================

class MovimientoInventario(BaseModel):
    id_producto: int
    tipo_movimiento: str
    cantidad: int
    motivo: str


class ProductoCreate(BaseModel):
    codigo_barras: str
    nombre: str
    descripcion: str | None = None
    id_categoria: int | None = None
    id_proveedor: int | None = None
    precio_compra: float
    precio_venta: float
    stock_actual: int
    stock_minimo: int = 5


# NUEVO: MODELO PARA REGISTRAR CATEGORÍAS

class CategoriaCreate(BaseModel):
    nombre: str


# MODELO PARA REGISTRAR PROVEEDORES

class ProveedorCreate(BaseModel):
    nombre_empresa: str
    contacto_nombre: str | None = None
    telefono: str | None = None
    email: str | None = None
    direccion: str | None = None


# ==========================================================
# AUTENTICACIÓN JWT
# ==========================================================

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="login"
)


def generar_token(usuario):
    ahora = datetime.now(timezone.utc)

    datos = {
        "sub": str(usuario["id_usuario"]),
        "rol": usuario["rol"],
        "iat": ahora,
        "exp": ahora + timedelta(
            minutes=JWT_EXPIRATION_MINUTES
        )
    }

    return jwt.encode(
        datos,
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )


def obtener_usuario_actual(
    token: Annotated[
        str,
        Depends(oauth2_scheme)
    ]
):
    error = HTTPException(
        status_code=401,
        detail="Token inválido o expirado",
        headers={
            "WWW-Authenticate": "Bearer"
        }
    )

    try:
        datos = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
            options={
                "require": ["sub", "exp"]
            }
        )

        id_usuario = int(datos["sub"])

    except (
        jwt.PyJWTError,
        ValueError,
        KeyError,
        TypeError
    ):
        raise error

    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT
                    id_usuario,
                    username,
                    rol
                FROM usuarios_inventario
                WHERE id_usuario = %s;
                """,
                (id_usuario,)
            )

            usuario = cursor.fetchone()

            if usuario is None:
                raise error

            return usuario

    finally:
        release_db_connection(conn)


# ==========================================================
# VERIFICACIÓN DEL ROL ADMINISTRADOR
# ==========================================================

def verificar_administrador(
    usuario: Annotated[
        dict,
        Depends(obtener_usuario_actual)
    ]
):
    if usuario["rol"] != "administrador":
        raise HTTPException(
            status_code=403,
            detail=(
                "Acceso exclusivo para administradores"
            )
        )

    return usuario


# ==========================================================
# LOGIN
# ==========================================================

@app.post(
    "/login",
    tags=["Autenticación"]
)
def login(
    form_data: Annotated[
        OAuth2PasswordRequestForm,
        Depends()
    ]
):
    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT
                    id_usuario,
                    username,
                    password_hash,
                    rol
                FROM usuarios_inventario
                WHERE username = %s;
                """,
                (form_data.username,)
            )

            usuario = cursor.fetchone()

            if usuario is None:
                raise HTTPException(
                    status_code=401,
                    detail=(
                        "Usuario o contraseña incorrectos"
                    )
                )

            password_valida = bcrypt.checkpw(
                form_data.password.encode("utf-8"),
                usuario["password_hash"].encode("utf-8")
            )

            if not password_valida:
                raise HTTPException(
                    status_code=401,
                    detail=(
                        "Usuario o contraseña incorrectos"
                    )
                )

            return {
                "access_token": generar_token(usuario),
                "token_type": "bearer"
            }

    finally:
        release_db_connection(conn)


# ==========================================================
# CONSULTAR USUARIO ACTUAL
# ==========================================================

@app.get(
    "/me",
    tags=["Autenticación"]
)
def consultar_usuario(
    usuario: Annotated[
        dict,
        Depends(obtener_usuario_actual)
    ]
):
    return {
        "id_usuario": usuario["id_usuario"],
        "username": usuario["username"],
        "rol": usuario["rol"]
    }


# ==========================================================
# ÁREA EXCLUSIVA DEL ADMINISTRADOR
# ==========================================================

@app.get(
    "/admin",
    tags=["Autenticación"]
)
def area_administrador(
    usuario: Annotated[
        dict,
        Depends(verificar_administrador)
    ]
):
    return {
        "mensaje": (
            "Acceso autorizado al administrador"
        ),
        "usuario": usuario["username"]
    }


# ==========================================================
# RUTA PRINCIPAL
# ==========================================================

@app.get("/")
def root():
    return RedirectResponse(
        url="/app/"
    )


# ==========================================================
# CONSULTAR INVENTARIO
# ==========================================================

@app.get(
    "/productos",
    tags=["Inventario"]
)
def obtener_inventario(
    usuario: Annotated[
        dict,
        Depends(obtener_usuario_actual)
    ]
):
    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:
            query = """
                SELECT
                    p.id_producto,
                    p.codigo_barras,
                    p.nombre AS producto,
                    c.nombre AS categoria,
                    prov.nombre_empresa AS proveedor,
                    p.stock_actual,
                    p.stock_minimo,
                    p.precio_venta
                FROM productos p
                LEFT JOIN categorias c
                    ON p.id_categoria = c.id_categoria
                LEFT JOIN proveedores prov
                    ON p.id_proveedor = prov.id_proveedor
                ORDER BY p.id_producto DESC;
            """

            cursor.execute(query)

            productos = cursor.fetchall()

            return {
                "productos": productos
            }

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=(
                f"Error al obtener el inventario: {str(e)}"
            )
        )

    finally:
        release_db_connection(conn)


# ==========================================================
# CREAR PRODUCTO
# SOLO ADMINISTRADOR
# ==========================================================

@app.post(
    "/productos",
    tags=["Inventario"]
)
def crear_producto(
    prod: ProductoCreate,
    usuario: Annotated[
        dict,
        Depends(verificar_administrador)
    ]
):
    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:
            query = """
                INSERT INTO productos (
                    codigo_barras,
                    nombre,
                    descripcion,
                    id_categoria,
                    id_proveedor,
                    precio_compra,
                    precio_venta,
                    stock_actual,
                    stock_minimo
                )
                VALUES (
                    %s, %s, %s, %s, %s,
                    %s, %s, %s, %s
                )
                RETURNING
                    id_producto,
                    nombre,
                    stock_actual;
            """

            cursor.execute(
                query,
                (
                    prod.codigo_barras,
                    prod.nombre,
                    prod.descripcion,
                    prod.id_categoria,
                    prod.id_proveedor,
                    prod.precio_compra,
                    prod.precio_venta,
                    prod.stock_actual,
                    prod.stock_minimo
                )
            )

            nuevo = cursor.fetchone()

            conn.commit()

            return {
                "mensaje": "Producto creado con éxito",
                "producto": nuevo
            }

    except Exception as e:
        conn.rollback()

        raise HTTPException(
            status_code=400,
            detail=(
                f"Error al crear producto: {str(e)}"
            )
        )

    finally:
        release_db_connection(conn)


# ==========================================================
# CONSULTAR CATEGORÍAS
# ADMINISTRADOR Y ALMACENISTA
# ==========================================================

@app.get(
    "/categorias",
    tags=["Catálogos"]
)
def obtener_categorias(
    usuario: Annotated[
        dict,
        Depends(obtener_usuario_actual)
    ]
):
    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT
                    id_categoria,
                    nombre
                FROM categorias
                ORDER BY nombre;
                """
            )

            categorias = cursor.fetchall()

            return {
                "categorias": categorias
            }

    finally:
        release_db_connection(conn)


# ==========================================================
# NUEVO ENDPOINT: REGISTRAR CATEGORÍA
# SOLO ADMINISTRADOR
# ==========================================================

@app.post(
    "/categorias",
    tags=["Catálogos"],
    status_code=201
)
def crear_categoria(
    categoria: CategoriaCreate,
    usuario: Annotated[
        dict,
        Depends(verificar_administrador)
    ]
):
    nombre = categoria.nombre.strip()

    if not nombre:
        raise HTTPException(
            status_code=400,
            detail=(
                "Escribe el nombre de la categoría"
            )
        )

    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:

            # Verificar que no exista otra categoría
            # con el mismo nombre.

            cursor.execute(
                """
                SELECT id_categoria
                FROM categorias
                WHERE LOWER(nombre) = LOWER(%s)
                LIMIT 1;
                """,
                (nombre,)
            )

            existente = cursor.fetchone()

            if existente:
                raise HTTPException(
                    status_code=409,
                    detail="La categoría ya existe"
                )

            # Registrar la categoría en Neon.

            cursor.execute(
                """
                INSERT INTO categorias (nombre)
                VALUES (%s)
                RETURNING
                    id_categoria,
                    nombre;
                """,
                (nombre,)
            )

            nueva = cursor.fetchone()

            conn.commit()

            return {
                "mensaje": (
                    "Categoría registrada con éxito"
                ),
                "categoria": nueva
            }

    except HTTPException:
        conn.rollback()
        raise

    except psycopg2.errors.UniqueViolation:
        conn.rollback()

        raise HTTPException(
            status_code=409,
            detail="La categoría ya existe"
        )

    except Exception:
        conn.rollback()

        raise HTTPException(
            status_code=500,
            detail=(
                "No se pudo registrar la categoría"
            )
        )

    finally:
        release_db_connection(conn)


# ==========================================================
# CONSULTAR PROVEEDORES
# ADMINISTRADOR Y ALMACENISTA
# ==========================================================

@app.get(
    "/proveedores",
    tags=["Catálogos"]
)
def obtener_proveedores(
    usuario: Annotated[
        dict,
        Depends(obtener_usuario_actual)
    ]
):
    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT
                    id_proveedor,
                    nombre_empresa
                FROM proveedores
                ORDER BY nombre_empresa;
                """
            )

            proveedores = cursor.fetchall()

            return {
                "proveedores": proveedores
            }

    finally:
        release_db_connection(conn)


# ==========================================================
# REGISTRAR NUEVO PROVEEDOR
# SOLO ADMINISTRADOR
# ==========================================================

@app.post(
    "/proveedores",
    tags=["Catálogos"],
    status_code=201
)
def crear_proveedor(
    prov: ProveedorCreate,
    usuario: Annotated[
        dict,
        Depends(verificar_administrador)
    ]
):
    nombre_empresa = prov.nombre_empresa.strip()

    if not nombre_empresa:
        raise HTTPException(
            status_code=400,
            detail=(
                "Escribe el nombre del proveedor"
            )
        )

    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:

            # Verificar si el proveedor ya existe.

            cursor.execute(
                """
                SELECT id_proveedor
                FROM proveedores
                WHERE LOWER(nombre_empresa) = LOWER(%s)
                LIMIT 1;
                """,
                (nombre_empresa,)
            )

            existente = cursor.fetchone()

            if existente:
                raise HTTPException(
                    status_code=409,
                    detail="El proveedor ya existe"
                )

            # Registrar nuevo proveedor.

            query = """
                INSERT INTO proveedores (
                    nombre_empresa,
                    contacto_nombre,
                    telefono,
                    email,
                    direccion
                )
                VALUES (%s, %s, %s, %s, %s)
                RETURNING
                    id_proveedor,
                    nombre_empresa;
            """

            cursor.execute(
                query,
                (
                    nombre_empresa,
                    prov.contacto_nombre,
                    prov.telefono,
                    prov.email,
                    prov.direccion
                )
            )

            nuevo = cursor.fetchone()

            conn.commit()

            return {
                "mensaje": (
                    "Proveedor registrado con éxito"
                ),
                "proveedor": nuevo
            }

    except HTTPException:
        conn.rollback()
        raise

    except psycopg2.errors.UniqueViolation:
        conn.rollback()

        raise HTTPException(
            status_code=409,
            detail="El proveedor ya existe"
        )

    except Exception:
        conn.rollback()

        raise HTTPException(
            status_code=500,
            detail=(
                "No se pudo registrar el proveedor"
            )
        )

    finally:
        release_db_connection(conn)


# ==========================================================
# CONSULTAR ALERTAS DE STOCK BAJO
# ==========================================================

@app.get(
    "/productos/alertas",
    tags=["Inventario"]
)
def obtener_alertas_stock(
    usuario: Annotated[
        dict,
        Depends(obtener_usuario_actual)
    ]
):
    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT
                    id_producto,
                    codigo_barras,
                    nombre,
                    stock_actual,
                    stock_minimo
                FROM productos
                WHERE stock_actual <= stock_minimo;
                """
            )

            alertas = cursor.fetchall()

            return {
                "alertas_stock": alertas
            }

    finally:
        release_db_connection(conn)


# ==========================================================
# REGISTRAR MOVIMIENTOS DE INVENTARIO
#
# ADMINISTRADOR:
# ENTRADA, SALIDA Y AJUSTE
#
# ALMACENISTA:
# ENTRADA Y SALIDA
# ==========================================================

@app.post(
    "/movimientos",
    tags=["Movimientos"]
)
def registrar_movimiento(
    movimiento: MovimientoInventario,
    usuario: Annotated[
        dict,
        Depends(obtener_usuario_actual)
    ]
):
    tipo = movimiento.tipo_movimiento.upper()

    # Los ajustes son exclusivos del administrador.

    if (
        tipo == "AJUSTE"
        and usuario["rol"] != "administrador"
    ):
        raise HTTPException(
            status_code=403,
            detail=(
                "Solo el administrador puede realizar "
                "ajustes de inventario"
            )
        )

    # Validar el tipo de movimiento.

    if tipo not in [
        "ENTRADA",
        "SALIDA",
        "AJUSTE"
    ]:
        raise HTTPException(
            status_code=400,
            detail="Tipo de movimiento inválido"
        )

    # Validar cantidad.

    if movimiento.cantidad <= 0:
        raise HTTPException(
            status_code=400,
            detail=(
                "La cantidad debe ser mayor a cero."
            )
        )

    conn = get_db_connection()

    try:
        with conn.cursor() as cursor:

            # Bloquear el producto mientras
            # se actualiza el stock.

            cursor.execute(
                """
                SELECT stock_actual
                FROM productos
                WHERE id_producto = %s
                FOR UPDATE;
                """,
                (movimiento.id_producto,)
            )

            producto = cursor.fetchone()

            if not producto:
                raise HTTPException(
                    status_code=404,
                    detail="Producto no encontrado."
                )

            stock_actual = producto["stock_actual"]

            # Calcular el nuevo stock.

            if tipo == "ENTRADA":
                nuevo_stock = (
                    stock_actual + movimiento.cantidad
                )

            elif tipo == "SALIDA":
                nuevo_stock = (
                    stock_actual - movimiento.cantidad
                )

                if nuevo_stock < 0:
                    raise HTTPException(
                        status_code=400,
                        detail=(
                            "Stock insuficiente. "
                            f"Stock actual: {stock_actual}. "
                            "Cantidad solicitada: "
                            f"{movimiento.cantidad}"
                        )
                    )

            elif tipo == "AJUSTE":
                # En un ajuste, la cantidad
                # representa el stock final.

                nuevo_stock = movimiento.cantidad

            # Actualizar el stock del producto.

            cursor.execute(
                """
                UPDATE productos
                SET stock_actual = %s
                WHERE id_producto = %s;
                """,
                (
                    nuevo_stock,
                    movimiento.id_producto
                )
            )

            # Registrar movimiento en el historial.

            query = """
                INSERT INTO historial_inventario (
                    id_producto,
                    tipo_movimiento,
                    cantidad,
                    motivo
                )
                VALUES (%s, %s, %s, %s)
                RETURNING
                    id_movimiento,
                    fecha_movimiento;
            """

            cursor.execute(
                query,
                (
                    movimiento.id_producto,
                    tipo,
                    movimiento.cantidad,
                    movimiento.motivo
                )
            )

            resultado = cursor.fetchone()

            # Confirmar todos los cambios.

            conn.commit()

            return {
                "mensaje": (
                    f"Movimiento '{tipo}' "
                    "registrado con éxito."
                ),
                "stock_anterior": stock_actual,
                "stock_actual": nuevo_stock,
                "detalle": resultado
            }

    except HTTPException as he:
        conn.rollback()
        raise he

    except psycopg2.errors.RaiseException as e:
        conn.rollback()

        detalle = (
            e.pgerror.split("\n")[0]
            if e.pgerror
            else str(e)
        )

        raise HTTPException(
            status_code=400,
            detail=detalle
        )

    except Exception as e:
        conn.rollback()

        raise HTTPException(
            status_code=500,
            detail=(
                "Error interno al registrar movimiento: "
                f"{str(e)}"
            )
        )

    finally:
        release_db_connection(conn)


# ==========================================================
# FRONTEND
# ==========================================================

STATIC_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "static"
)

if os.path.exists(STATIC_DIR):
    app.mount(
        "/app",
        StaticFiles(
            directory=STATIC_DIR,
            html=True
        ),
        name="frontend"
    )
