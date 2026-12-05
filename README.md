# Aplicación web de consultas académicas

Aplicación web para realizar consultas académicas.

> Actualmente, la aplicación lee la respuesta de contenido/respuesta.txt.
> No genera respuestas con una IA ni busca información dentro de los distintos PDF disponibles.

## Componentes

- server.py: Funciona como servidor HTTP. Maneja la autenticación, las sesiones, la administración de usuarios y las consultas.
- web/: Contiene la interfaz HTML, los estilos CSS e imágenes que se utilizan.
  - acceso.html: Fichero dedicado al registro e inicio de sesión.
  - index.html: Fichero dedicado al envío de consultas e historial de respuestas.
  - ajustes.html: Fichero que permite el cambio de contraseñas de los usuarios y la gestión de usuarios.
- contenido/respuesta.txt: Fichero de texto que se devuelve como respuesta a las consultas hasta que se implementen las funciones con IA que devuelvan la respuesta.
- datos/: Carpeta que contiene las bases SQLite para usuarios e historial de consultas.

## Requisitos

- Python 3.
- Las bases de datos datos/usuarios.db y datos/consultas.db deben existir y tener el esquema esperado por el servidor.

## Ejecución

Desde la carpeta del proyecto ejecutar:

python server.py                               -> arranca el servidor en http://localhost:8000
python server.py add <usuario> <contraseña>    -> crea un usuario (o cambia su contraseña)
python server.py role <usuario> <admin|user>   -> asigna admin o user

## Visualización

Desde un navegador ejecutar: http://localhost:8000
Para visualizar distintos usuarios de manera simultánea utilizar diferentes navegadores o sesiones de navegador.
