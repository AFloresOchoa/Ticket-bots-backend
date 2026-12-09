// Dependencias: criptografía para tokens, bcrypt para contraseñas, Express y conexión MySQL.
const crypto = require('node:crypto');
const bcrypt = require('bcrypt');
const express = require('express');
const db = require('./db');

const app = express();
const PORT = 3000;

// Interpreta el cuerpo JSON de las solicitudes antes de llegar a las rutas.
app.use(express.json());

// Validaciones y respuestas comunes

// Las rutas que leen JSON requieren un número entero positivo. Enviar "7" como texto no pasa esta validación.
function esEnteroPositivo(valor) {
    return Number.isSafeInteger(valor) && valor > 0;
}

// El formato Bearer permite separar el token del encabezado Authorization antes de buscar la sesión.
function leerTokenBearer(req) {
    const coincidencia = /^Bearer ([a-f0-9]{64})$/i.exec(req.get('Authorization') || '');
    return coincidencia ? coincidencia[1] : null;
}

// Se compara el resumen del token con el valor guardado en MySQL. El cliente recibe el token original en el login.
function calcularHashToken(token) {
    return crypto.createHash('sha256').update(token).digest('hex');
}

// OPTIONS responde a la comprobación del navegador antes de enviar una solicitud entre orígenes.
function responderPreflight(metodos, encabezados) {
    return (req, res) => {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Access-Control-Allow-Methods', metodos);
        res.setHeader('Access-Control-Allow-Headers', encabezados);
        res.sendStatus(204);
    };
}

// Puntuación y registro de comportamiento

function obtenerNivelRiesgo(puntuacion) {
    if (puntuacion >= 100) return 'ALTO';
    if (puntuacion >= 50) return 'MEDIO';
    return 'BAJO';
}

// El puntaje se calcula con la suma de los aportes guardados para este Id_Sesion.
async function obtenerPuntaje(conexion, idSesion) {
    const [filas] = await conexion.execute(
        `SELECT COALESCE(SUM(Puntuacion), 0) AS Total
         FROM analisis_comportamiento
         WHERE Id_Sesion = ?`,
        [idSesion]
    );
    return Number(filas[0].Total);
}

// Cada patrón conserva su transacción y decide cómo manejar un fallo.
async function guardarAnalisis(conexion, {
    idSesion, inicio, fin, total, patron, frecuencia, puntos, acumulada
}) {
    await conexion.execute(
        `INSERT INTO analisis_comportamiento (
            Id_Sesion, Inicio_Ventana, Fin_Ventana, Total_Solicitudes,
            Patron_Detectado, Nivel_Sospecha, Frecuencia_Acciones,
            Puntuacion, Puntuacion_Acumulada
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
            idSesion, inicio, fin, total, patron,
            obtenerNivelRiesgo(acumulada), frecuencia, puntos, acumulada
        ]
    );
}

// Una sesión con un reto aprobado puede continuar sin acumular nuevos puntos.
// La relación reto → mitigacion → analisis_comportamiento permite localizar los retos de la sesión.
async function sesionTieneRetoAprobado(conexion, idSesion) {
    const [retos] = await conexion.execute(
        `SELECT r.Id_Reto
         FROM reto r
         JOIN mitigacion m ON m.Id_Mitigacion = r.Id_Mitigacion
         JOIN analisis_comportamiento a ON a.Id_Analisis = m.Id_Analisis
         WHERE a.Id_Sesion = ?
           AND r.Resultado = 'APROBADO'
         LIMIT 1`,
        [idSesion]
    );
    return retos.length > 0;
}

// Historiales de detección por sesión

// Estos Map se reinician al cerrar Node.js. Los puntos que ya están en MySQL se conservan.
const historialSesiones = new Map();
const ultimaRafagaRegistrada = new Map();
const intentosPorBoleto = new Map();
const ultimaRepeticionRegistrada = new Map();
const navegacionPorSesion = new Map();
const ultimoIntervaloRegistrado = new Map();

// Patrón 1: guarda 10 puntos por una ráfaga y evita registros repetidos durante la pausa configurada.
// El detector identifica la ráfaga y llama aquí para guardar su aporte. La pausa de 2 s limita registros repetidos.
async function registrarRafaga(idSesion, timestamps) {
    const finVentana = Math.max(...timestamps);
    const inicioVentana = finVentana - 2000;

    const ultima = ultimaRafagaRegistrada.get(idSesion);

    if (ultima !== undefined && finVentana - ultima < 2000) {
        return;
    }

    // Reservamos este registro antes de consultar MySQL.
    ultimaRafagaRegistrada.set(idSesion, finVentana);

    let conexion;

    try {
        conexion = await db.getConnection();
        await conexion.beginTransaction();

        // Serializa la actualización de puntos de esta sesión.
        await conexion.execute(
            'SELECT Id_Sesion FROM Sesion WHERE Id_Sesion = ? FOR UPDATE',
            [idSesion]
        );

        const puntos = 10;
        const acumulada = await obtenerPuntaje(conexion, idSesion) + puntos;

        await guardarAnalisis(conexion, {
            idSesion,
            inicio: new Date(inicioVentana),
            fin: new Date(finVentana),
            total: timestamps.length,
            patron: 'RAFAGA_SOLICITUDES',
            frecuencia: timestamps.length / 2,
            puntos: puntos,
            acumulada
        });

        await conexion.commit();

    } catch (error) {
        if (conexion) {
            await conexion.rollback().catch(() => {});
        }

        if (ultimaRafagaRegistrada.get(idSesion) === finVentana) {
            ultimaRafagaRegistrada.delete(idSesion);
        }

        console.error(
            'Error al registrar ráfaga:',
            error.code || error.name
        );

    } finally {
        if (conexion) conexion.release();
    }
}

// Patrón 2: registra 15 puntos por intentos repetidos sobre el mismo boleto.
// La pausa de 10 s se aplica a la combinación de sesión y boleto. Otros boletos tienen su propia marca.
async function registrarRepeticion(idSesion, idBoleto, tiempos) {
    const clave = `${idSesion}:${idBoleto}`;
    const fin = Math.max(...tiempos);
    const ultima = ultimaRepeticionRegistrada.get(clave);

    if (ultima !== undefined && fin - ultima < 10000) {
        return;
    }

    ultimaRepeticionRegistrada.set(clave, fin);

    let conexion;

    try {
        conexion = await db.getConnection();
        await conexion.beginTransaction();

        await conexion.execute(
            'SELECT Id_Sesion FROM Sesion WHERE Id_Sesion = ? FOR UPDATE',
            [idSesion]
        );

        const puntos = 15;
        const acumulada = await obtenerPuntaje(conexion, idSesion) + puntos;
        await guardarAnalisis(conexion, {
            idSesion,
            inicio: new Date(fin - 10000),
            fin: new Date(fin),
            total: tiempos.length,
            patron: `INTENTOS_REPETIDOS_BOLETO:${idBoleto}`,
            frecuencia: tiempos.length / 10,
            puntos: puntos,
            acumulada
        });

        await conexion.commit();

    } catch (error) {
        if (conexion) {
            await conexion.rollback().catch(() => {});
        }

        if (ultimaRepeticionRegistrada.get(clave) === fin) {
            ultimaRepeticionRegistrada.delete(clave);
        }

        // El middleware responderá 500 si no pudo guardar el análisis.
        throw error;

    } finally {
        if (conexion) conexion.release();
    }
}

// Patrón 4: registra 20 puntos cuando los intervalos entre solicitudes son casi iguales.
// La comprobación estadística ya se hizo en el detector. Aquí se registra el aporte con una pausa de 10 s.
async function registrarIntervalos(idSesion, tiempos) {
    const inicio = tiempos[0];
    const fin = tiempos[tiempos.length - 1];
    const ultima = ultimoIntervaloRegistrado.get(idSesion);

    // Como máximo un aporte cada 10 segundos por sesión.
    if (ultima !== undefined && fin - ultima < 10000) {
        return;
    }

    ultimoIntervaloRegistrado.set(idSesion, fin);

    let conexion;

    try {
        conexion = await db.getConnection();
        await conexion.beginTransaction();

        await conexion.execute(
            'SELECT Id_Sesion FROM Sesion WHERE Id_Sesion = ? FOR UPDATE',
            [idSesion]
        );

        const acumulada = await obtenerPuntaje(conexion, idSesion) + 20;

        // Intervalos observados por segundo.
        const frecuencia =
            (tiempos.length - 1) / ((fin - inicio) / 1000);

        await guardarAnalisis(conexion, {
            idSesion,
            inicio: new Date(inicio),
            fin: new Date(fin),
            total: tiempos.length,
            patron: 'INTERVALOS_CASI_IDENTICOS',
            frecuencia: frecuencia,
            puntos: 20,
            acumulada
        });

        await conexion.commit();

    } catch (error) {
        if (conexion) {
            await conexion.rollback().catch(() => {});
        }

        if (ultimoIntervaloRegistrado.get(idSesion) === fin) {
            ultimoIntervaloRegistrado.delete(idSesion);
        }

        throw error;

    } finally {
        if (conexion) conexion.release();
    }
}

// Patrón 5: detecta reservas vencidas sin compra y, si cumple los umbrales, suma 25 puntos.
async function detectarAcaparamiento(idSesion) {
    let conexion;

    try {
        conexion = await db.getConnection();
        await conexion.beginTransaction();

        // Coordina la acumulación con los otros patrones.
        await conexion.execute(
            'SELECT Id_Sesion FROM Sesion WHERE Id_Sesion = ? FOR UPDATE',
            [idSesion]
        );

        const [reloj] = await conexion.execute(
            'SELECT CURRENT_TIMESTAMP(3) AS Ahora'
        );

        const fin = new Date(reloj[0].Ahora);
        let inicio = new Date(fin.getTime() - 15 * 60 * 1000);

        const [anteriores] = await conexion.execute(
            `SELECT Fin_Ventana
             FROM analisis_comportamiento
             WHERE Id_Sesion = ?
               AND Patron_Detectado = 'ACAPARAMIENTO_RESERVAS'
             ORDER BY Id_Analisis DESC
             LIMIT 1`,
            [idSesion]
        );

        // Evita volver a puntuar las mismas reservas vencidas.
        if (anteriores.length > 0) {
            const ultimoFin = new Date(anteriores[0].Fin_Ventana);

            if (ultimoFin > inicio) {
                inicio = ultimoFin;
            }
        }

        // Se cuentan reservas cuyo vencimiento ya llegó, sin compra confirmada, dentro de la ventana evaluada.
        const [reservas] = await conexion.execute(
            `SELECT
                COUNT(*) AS Total,
                COUNT(DISTINCT r.Id_Boleto) AS Boletos
             FROM reserva r
             WHERE r.Id_Sesion = ?
               AND r.Estado IN ('ACTIVA', 'EXPIRADA')
               AND r.Fecha_Vencimiento > ?
               AND r.Fecha_Vencimiento <= ?
               AND NOT EXISTS (
                   SELECT 1
                   FROM compra c
                   WHERE c.Id_Reserva = r.Id_Reserva
                     AND c.Estado_Compra = 'CONFIRMADA'
               )`,
            [idSesion, inicio, fin]
        );

        const total = Number(reservas[0].Total);
        const distintos = Number(reservas[0].Boletos);

        // Se deben cumplir ambos mínimos: seis reservas vencidas y tres boletos distintos.
        if (total < 6 || distintos < 3) {
            await conexion.rollback();
            return false;
        }

        const acumulada = await obtenerPuntaje(conexion, idSesion) + 25;

        const segundos = Math.max(
            (fin.getTime() - inicio.getTime()) / 1000,
            0.001
        );

        await guardarAnalisis(conexion, {
            idSesion,
            inicio: inicio,
            fin: fin,
            total: total,
            patron: 'ACAPARAMIENTO_RESERVAS',
            frecuencia: total / segundos,
            puntos: 25,
            acumulada
        });

        await conexion.commit();
        return true;

    } catch (error) {
        if (conexion) {
            await conexion.rollback().catch(() => {});
        }

        throw error;

    } finally {
        if (conexion) conexion.release();
    }
}

// Contador temporal de compras sin reserva válida; se guarda en memoria por sesión.
const comprasInvalidasPorSesion = new Map();

// Patrón 6: acumula intentos de compra inválidos y registra 20 puntos al alcanzar el umbral.
// Esta función recibe intentos que llegaron al manejador de compra y resultaron tener una reserva inválida.
async function registrarCompraInvalida(idSesion) {
    let conexion;

    try {
        conexion = await db.getConnection();
        await conexion.beginTransaction();

        // Coordina el conteo y la puntuación de esta sesión.
        await conexion.execute(
            'SELECT Id_Sesion FROM Sesion WHERE Id_Sesion = ? FOR UPDATE',
            [idSesion]
        );

        if (await sesionTieneRetoAprobado(conexion, idSesion)) {
            await conexion.commit();
            return false;
        }

        const [reloj] = await conexion.execute(
            'SELECT CURRENT_TIMESTAMP(3) AS Ahora'
        );

        const fin = new Date(reloj[0].Ahora);
        const ahora = fin.getTime();

        const tiempos = (
            comprasInvalidasPorSesion.get(idSesion) || []
        ).filter(t => ahora - t >= 0 && ahora - t < 30000);

        tiempos.push(ahora);
        comprasInvalidasPorSesion.set(idSesion, tiempos);

        // El conteo temporal vive en memoria. La última puntuación de este patrón se consulta en MySQL.
        const [anteriores] = await conexion.execute(
            `SELECT Fin_Ventana
             FROM analisis_comportamiento
             WHERE Id_Sesion = ?
               AND Patron_Detectado = 'COMPRA_SIN_RESERVA_VALIDA'
             ORDER BY Id_Analisis DESC
             LIMIT 1`,
            [idSesion]
        );

        const ultimoRegistro = anteriores.length > 0
            ? new Date(anteriores[0].Fin_Ventana).getTime()
            : null;

        const enPausa = ultimoRegistro !== null &&
            ahora - ultimoRegistro < 30000;

        // Se necesitan cuatro intentos en menos de 30 s y que haya terminado la pausa desde el último aporte.
        if (tiempos.length < 4 || enPausa) {
            await conexion.commit();
            return false;
        }

        const acumulada = await obtenerPuntaje(conexion, idSesion) + 20;

        await guardarAnalisis(conexion, {
            idSesion,
            inicio: new Date(ahora - 30000),
            fin: fin,
            total: tiempos.length,
            patron: 'COMPRA_SIN_RESERVA_VALIDA',
            frecuencia: tiempos.length / 30,
            puntos: 20,
            acumulada
        });

        await conexion.commit();

        if (acumulada >= 100) {
            // Libera la conexión antes de activar el bloqueo.
            conexion.release();
            conexion = null;

            await activarBloqueoTemporal(idSesion);
        }

        // Los intentos contabilizados no vuelven a sumar.
        comprasInvalidasPorSesion.set(idSesion, []);

        return true;

    } catch (error) {
        if (conexion) {
            await conexion.rollback().catch(() => {});
        }

        throw error;

    } finally {
        if (conexion) conexion.release();
    }
}

// Guarda información de una solicitud para mantener trazabilidad del comportamiento.
// Esta bitácora registra operaciones. El acumulado de sospecha se obtiene de analisis_comportamiento.
async function registrarSolicitud({
    idSesion,
    tipoAccion,
    fechaHora,
    ruta,
    metodo,
    codigoHTTP,
    idBoleto = null
}) {
    try {
        // Obtenemos el número de solicitud actual de forma rápida sin bloquear la BD crítica
        const [conteo] = await db.execute(
            `SELECT COUNT(*) AS Total FROM registro_comportamiento WHERE Id_Sesion = ?`,
            [idSesion]
        );
        const numeroSolicitud = (conteo[0]?.Total || 0) + 1;

        // Calculamos el intervalo con respecto al registro previo si existe
        const [anteriores] = await db.execute(
            `SELECT Fecha_Hora FROM registro_comportamiento WHERE Id_Sesion = ? ORDER BY Numero_Solicitud DESC LIMIT 1`,
            [idSesion]
        );

        let intervalo = null;
        if (anteriores.length > 0) {
            intervalo = Math.max(
                0,
                fechaHora.getTime() - new Date(anteriores[0].Fecha_Hora).getTime()
            );
        }

        await db.execute(
            `INSERT INTO registro_comportamiento (
                Id_Sesion,
                Tipo_Accion,
                Fecha_Hora,
                Intervalo_Accion,
                Numero_Solicitud,
                Ruta,
                Metodo_HTTP,
                Codigo_HTTP,
                Id_Boleto
             )
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [
                idSesion,
                tipoAccion,
                fechaHora,
                intervalo,
                numeroSolicitud,
                ruta,
                metodo,
                codigoHTTP,
                idBoleto
            ]
        );
    } catch (error) {
        console.error('Error al registrar comportamiento de forma asíncrona:', error.code || error.name);
    }
}

// Ante riesgo alto, bloquea al usuario por cinco minutos y cierra sus sesiones activas.
// El bloqueo de la cuenta y el cierre de sus sesiones se guardan dentro de la misma transacción.
async function activarBloqueoTemporal(idSesion) {
    let conexion;

    try {
        conexion = await db.getConnection();
        await conexion.beginTransaction();

        // Identifica al usuario de la sesión.
        const [sesiones] = await conexion.execute(
            `SELECT Id_Usuario
             FROM Sesion
             WHERE Id_Sesion = ?`,
            [idSesion]
        );

        if (sesiones.length === 0) {
            throw new Error('SESION_NO_ENCONTRADA');
        }

        const idUsuario = sesiones[0].Id_Usuario;

        // Usa el mismo bloqueo de usuario que /login.
        const [usuarios] = await conexion.execute(
            `SELECT
                Bloqueado_Hasta,
                Bloqueado_Hasta > CURRENT_TIMESTAMP(3) AS Bloqueo_Activo
             FROM Usuario
             WHERE Id_Usuario = ?
             FOR UPDATE`,
            [idUsuario]
        );

        if (usuarios.length === 0) {
            throw new Error('USUARIO_NO_ENCONTRADO');
        }

        // No extiende ni duplica un bloqueo que ya está activo.
        if (Number(usuarios[0].Bloqueo_Activo) === 1) {
            await conexion.commit();

            return {
                Bloqueado_Hasta: usuarios[0].Bloqueado_Hasta
            };
        }

        // FOR UPDATE bloquea temporalmente la fila en MySQL durante la transacción. Bloqueado_Hasta controla el acceso a la cuenta.
        const [estadoSesion] = await conexion.execute(
            `SELECT Estado
             FROM Sesion
             WHERE Id_Sesion = ?
             FOR UPDATE`,
            [idSesion]
        );

        // Una sesión cerrada no puede volver a activar el bloqueo.
        if (estadoSesion[0].Estado !== 'ACTIVA') {
            await conexion.commit();
            return null;
        }

        const [analisis] = await conexion.execute(
            `SELECT Id_Analisis
             FROM analisis_comportamiento
             WHERE Id_Sesion = ?
             ORDER BY Id_Analisis DESC
             LIMIT 1`,
            [idSesion]
        );

        const [puntuaciones] = await conexion.execute(
            `SELECT COALESCE(SUM(Puntuacion), 0) AS Total
             FROM analisis_comportamiento
             WHERE Id_Sesion = ?`,
            [idSesion]
        );

        if (
            analisis.length === 0 ||
            Number(puntuaciones[0].Total) < 100
        ) {
            await conexion.commit();
            return null;
        }

        await conexion.execute(
            `UPDATE Usuario
             SET Bloqueado_Hasta =
                 DATE_ADD(CURRENT_TIMESTAMP(3), INTERVAL 5 MINUTE)
             WHERE Id_Usuario = ?`,
            [idUsuario]
        );

        const [bloqueo] = await conexion.execute(
            `SELECT Bloqueado_Hasta
             FROM Usuario
             WHERE Id_Usuario = ?`,
            [idUsuario]
        );

        const hasta = bloqueo[0].Bloqueado_Hasta;

        await conexion.execute(
            `INSERT INTO mitigacion (
                Id_Analisis,
                Tipo_Mitigacion,
                Resultado,
                Fecha_Fin,
                Estado
             ) VALUES (
                ?,
                'BLOQUEO_TEMPORAL',
                'Bloqueo de cinco minutos por riesgo alto',
                ?,
                'ACTIVA'
             )`,
            [analisis[0].Id_Analisis, hasta]
        );

        // Invalida todos los tokens activos de ese usuario.
        await conexion.execute(
            `UPDATE Sesion
             SET Estado = 'CERRADA',
                 Hora_Final = CURRENT_TIMESTAMP(3)
             WHERE Id_Usuario = ?
               AND Estado = 'ACTIVA'`,
            [idUsuario]
        );

        await conexion.commit();

        return {
            Bloqueado_Hasta: hasta
        };

    } catch (error) {
        if (conexion) {
            await conexion.rollback().catch(() => {});
        }

        throw error;

    } finally {
        if (conexion) conexion.release();
    }
}

// Cinco solicitudes consecutivas producen cuatro intervalos en milisegundos.
// El patrón exige cuatro intervalos válidos y una desviación menor que 15 ms. Una desviación de 15 exactos queda fuera.
function tieneIntervalosCasiIdenticos(ultimasSolicitudes) {
    if (ultimasSolicitudes.length !== 5) return false;

    const intervalos = ultimasSolicitudes.slice(1).map(
        (momento, indice) => momento - ultimasSolicitudes[indice]
    );
    const promedio = intervalos.reduce((suma, intervalo) => suma + intervalo, 0)
        / intervalos.length;
    const varianza = intervalos.reduce(
        (suma, intervalo) => suma + (intervalo - promedio) ** 2, 0
    ) / intervalos.length;
    const desviacionEstandar = Math.sqrt(varianza);

    return intervalos.every(intervalo => intervalo > 0 && intervalo < 1000)
        && desviacionEstandar < 15;
}

// Conserva hasta cuatro intentos del mismo boleto en una ventana de diez segundos.
// El historial se agrupa por sesión y boleto. Se eliminan intentos de 10 s o más antes de agregar el actual.
function obtenerIntentosRepetidos(req, idSesion, idBoleto, ahora) {
    if (req.method !== 'POST' || req.path !== '/reservas') return null;
    if (!esEnteroPositivo(idBoleto)) return null;

    const clave = `${idSesion}:${idBoleto}`;
    const intentos = (intentosPorBoleto.get(clave) || [])
        .filter(momento => ahora - momento < 10000);

    intentos.push(ahora);
    if (intentos.length > 4) intentos.shift();
    intentosPorBoleto.set(clave, intentos);

    return intentos.length >= 4 ? intentos : null;
}

// Evalúa el comportamiento de la sesión antes de procesar la reserva o la compra.
async function detectorBots(req, res, next) {
    // La marca de tiempo se toma al entrar al detector, antes de consultar MySQL.
    res.setHeader('Access-Control-Allow-Origin', '*');
    const ahora = Date.now();
    const token = leerTokenBearer(req);

    if (!token) {
        return res.status(401).json({
            mensaje: 'Debes iniciar sesión con un token válido'
        });
    }

    try {
        const tokenHash = calcularHashToken(token);
        const [sesiones] = await db.execute(
            `SELECT Id_Sesion
            FROM Sesion
            WHERE Contraseña = ?
            AND Estado = 'ACTIVA'
            AND Fecha_Vencimiento > CURRENT_TIMESTAMP(3)`,
        [tokenHash]
        );

        if (sesiones.length === 0) {
            return res.status(401).json({
                mensaje: 'La sesión no es válida o ha vencido'
            });
        }

        const idSesion = sesiones[0].Id_Sesion;
        // Un reto aprobado permite continuar con las validaciones propias de reserva o compra.
        if (await sesionTieneRetoAprobado(db, idSesion)) {
            return next();
        }

        const idBoleto = req.body?.Id_Boleto;
        const intentosRepetidos = obtenerIntentosRepetidos(req, idSesion, idBoleto, ahora);

        if (intentosRepetidos) {
            await registrarRepeticion(idSesion, idBoleto, intentosRepetidos);
        }

        if (!historialSesiones.has(idSesion)) {
            historialSesiones.set(idSesion, []);
        }

        const marcasDeTiempo = historialSesiones.get(idSesion);
        marcasDeTiempo.push(ahora);

        // El historial guarda como máximo las últimas diez solicitudes.
        if (marcasDeTiempo.length > 10) marcasDeTiempo.shift();

        // La lista indica qué patrones se detectaron en esta solicitud. Un patrón puede estar en pausa y no sumar puntos.
        const patronesDetectados = [];
        const acaparamientoDetectado = await detectarAcaparamiento(idSesion);

        if (acaparamientoDetectado) {
            patronesDetectados.push('ACAPARAMIENTO_RESERVAS');
        }

        // Solo se incluyen marcas de menos de 2 s. La solicitud actual también cuenta, así que la séptima puede activar la ráfaga.
        const solicitudesRecientes = marcasDeTiempo.filter(
            t => ahora - t >= 0 && ahora - t < 2000
        );

        if (solicitudesRecientes.length > 6) {
            await registrarRafaga(idSesion, solicitudesRecientes);
            patronesDetectados.push('RAFAGA_SOLICITUDES');
        }

        if (intentosRepetidos) {
            patronesDetectados.push('INTENTOS_REPETIDOS_BOLETO');
        }

        // Se toman cinco solicitudes para obtener cuatro diferencias entre marcas consecutivas.
        const ultimasSolicitudes = marcasDeTiempo.slice(-5);
console.log('[Prueba de intervalos]', {
    idSesion,
    cantidad: ultimasSolicitudes.length,
    intervalosMs: ultimasSolicitudes.slice(1).map(
        (momento, indice) => momento - ultimasSolicitudes[indice]
    )
});
        if (tieneIntervalosCasiIdenticos(ultimasSolicitudes)) {
            await registrarIntervalos(idSesion, ultimasSolicitudes);
            patronesDetectados.push('INTERVALOS_CASI_IDENTICOS');
        }

        // El puntaje se consulta después de registrar los patrones detectados.
        const puntuacionAcumulada = await obtenerPuntaje(db, idSesion);

        // La decisión de mayor riesgo se evalúa primero. El bloqueo aplica desde 100 puntos.
        if (puntuacionAcumulada >= 100) {
            const bloqueo = await activarBloqueoTemporal(idSesion);

            res.setHeader('Access-Control-Allow-Origin', '*');

            if (!bloqueo) {
                return res.status(401).json({
                    mensaje: 'La sesión ya no está activa. Inicia sesión nuevamente'
                });
            }

            return res.status(403).json({
                codigo: 'BLOQUEO_TEMPORAL',
                mensaje: 'Usuario bloqueado durante cinco minutos por riesgo alto',
                Bloqueado_Hasta: bloqueo.Bloqueado_Hasta,
                Puntuacion_Acumulada: puntuacionAcumulada,
                Requiere_Nuevo_Login: true
            });
        }

        // Al llegar aquí, el acumulado es menor que 100. De 50 a 99 se crea o reutiliza un reto.
        if (puntuacionAcumulada >= 50) {
            const idReto = await crearRetoParaSesion(idSesion);

            res.setHeader('Access-Control-Allow-Origin', '*');

            return res.status(403).json({
                codigo: 'RETO_REQUERIDO',
                mensaje: 'Debes resolver un reto de validación para continuar',
                Id_Reto: idReto,
                Puntuacion_Acumulada: puntuacionAcumulada
            });
        }

        // Por debajo de 50, detectar un patrón en esta solicitud basta para devolver 429.
        if (patronesDetectados.length > 0) {
            return res.status(429).json({
                mensaje: patronesDetectados.length === 1 &&
                         patronesDetectados.includes('INTERVALOS_CASI_IDENTICOS')
                    ? 'Patrón de intervalo casi idéntico'
                    : 'Se detectaron patrones de comportamiento sospechoso'
            });
        }

        // next() entrega la solicitud al manejador de reserva o compra para que valide la operación.
        next();
    } catch (error) {
        console.error(
            'Error al validar sesión o analizar solicitudes:',
            error.code || error.name
        );

        return res.status(500).json({
            mensaje: 'No se pudo validar la sesión o analizar la solicitud'
        });
    }
}

// Construye una pregunta visual con opciones mezcladas y conserva la respuesta correcta para el servidor.
function generarRetoVisual() {
    const { randomInt, randomUUID } = require('node:crypto');

    const situaciones = [
        {
            situacion: 'Una persona está bajo la lluvia.',
            pregunta: '¿Qué objeto le ayuda a protegerse de la lluvia?',
            objetos: [
                { nombre: 'Paraguas', simbolo: '☂️' },
                { nombre: 'Tenedor', simbolo: '🍴' },
                { nombre: 'Almohada', simbolo: '🛏️' }
            ]
        },
        {
            situacion: 'Una persona necesita cortar una hoja de papel.',
            pregunta: '¿Qué objeto debe utilizar?',
            objetos: [
                { nombre: 'Tijeras', simbolo: '✂️' },
                { nombre: 'Llave', simbolo: '🔑' },
                { nombre: 'Zapato', simbolo: '👟' }
            ]
        },
        {
            situacion: 'Una persona necesita barrer el piso.',
            pregunta: '¿Qué objeto debe utilizar?',
            objetos: [
                { nombre: 'Escoba', simbolo: '🧹' },
                { nombre: 'Lápiz', simbolo: '✏️' },
                { nombre: 'Taza', simbolo: '☕' }
            ]
        }
    ];

    const elegida = situaciones[randomInt(situaciones.length)];

    const opciones = elegida.objetos.map(objeto => ({
        id: randomUUID(),
        nombre: objeto.nombre,
        simbolo: objeto.simbolo
    }));

    // En el catálogo, el primer objeto es la respuesta correcta.
    const respuestaCorrecta = opciones[0].id;

    // Cambiar aleatoriamente el orden de las opciones.
    for (let i = opciones.length - 1; i > 0; i--) {
        const j = randomInt(i + 1);
        [opciones[i], opciones[j]] = [opciones[j], opciones[i]];
    }

    // Los datos que se muestran al cliente y la opción correcta se devuelven por separado a quien crea el reto.
    return {
        datosReto: {
            situacion: elegida.situacion,
            pregunta: elegida.pregunta,
            opciones
        },
        respuestaCorrecta
    };
}

// Crea o reutiliza el reto pendiente asociado a la sesión y registra su mitigación.
async function crearRetoParaSesion(idSesion) {
    let conexion;

    try {
        conexion = await db.getConnection();
        await conexion.beginTransaction();

        // Coordina las solicitudes simultáneas de esta sesión.
        const [sesiones] = await conexion.execute(
            `SELECT Id_Sesion
             FROM Sesion
             WHERE Id_Sesion = ?
               AND Estado = 'ACTIVA'
               AND Fecha_Vencimiento > CURRENT_TIMESTAMP(3)
             FOR UPDATE`,
            [idSesion]
        );

        if (sesiones.length === 0) {
            throw new Error('SESION_NO_VALIDA');
        }

        // Cierra los retos vencidos antes de buscar uno pendiente.
    await conexion.execute(
        `UPDATE reto r
        JOIN mitigacion m
        ON m.Id_Mitigacion = r.Id_Mitigacion
        JOIN analisis_comportamiento a
        ON a.Id_Analisis = m.Id_Analisis
        SET r.Resultado = 'EXPIRADO',
            m.Estado = 'FINALIZADA',
            m.Resultado = 'El reto venció sin resolverse',
            m.Fecha_Fin = CURRENT_TIMESTAMP(3)
        WHERE a.Id_Sesion = ?
        AND r.Resultado = 'PENDIENTE'
        AND r.Fecha_Vencimiento <= CURRENT_TIMESTAMP(3)`,
        [idSesion]
    );
        // Evita crear varios retos pendientes para la misma sesión.
        // Reutilizar el reto pendiente evita generar otro cada vez que la sesión intenta continuar.
        const [pendientes] = await conexion.execute(
            `SELECT r.Id_Reto
             FROM reto r
             JOIN mitigacion m
               ON m.Id_Mitigacion = r.Id_Mitigacion
             JOIN analisis_comportamiento a
               ON a.Id_Analisis = m.Id_Analisis
             WHERE a.Id_Sesion = ?
               AND r.Resultado = 'PENDIENTE'
             ORDER BY r.Id_Reto DESC
             LIMIT 1`,
            [idSesion]
        );

        if (pendientes.length > 0) {
            await conexion.commit();
            return pendientes[0].Id_Reto;
        }

        // El análisis más reciente permite vincular la mitigación con la actividad de la sesión.
        const [analisis] = await conexion.execute(
            `SELECT Id_Analisis
             FROM analisis_comportamiento
             WHERE Id_Sesion = ?
             ORDER BY Id_Analisis DESC
             LIMIT 1`,
            [idSesion]
        );

        if (analisis.length === 0) {
            throw new Error('SESION_SIN_ANALISIS');
        }

        const reto = generarRetoVisual();

        const [mitigacion] = await conexion.execute(
            `INSERT INTO mitigacion (
                Id_Analisis, Tipo_Mitigacion, Estado
             ) VALUES (?, 'CAPTCHA', 'ACTIVA')`,
            [analisis[0].Id_Analisis]
        );

        const [resultado] = await conexion.execute(
            `INSERT INTO reto (
                Id_Mitigacion,
                Tipo_Reto,
                Fecha_Vencimiento,
                Datos_Reto,
                Respuesta_Correcta
             ) VALUES (
                ?,
                'OBJETO_ADECUADO',
                DATE_ADD(CURRENT_TIMESTAMP(3), INTERVAL 5 MINUTE),
                ?,
                ?
             )`,
            [
                mitigacion.insertId,
                JSON.stringify(reto.datosReto),
                reto.respuestaCorrecta
            ]
        );

        await conexion.commit();
        return resultado.insertId;

    } catch (error) {
        if (conexion) {
            await conexion.rollback().catch(() => {});
        }

        throw error;

    } finally {
        if (conexion) conexion.release();
    }
}

// Catálogo de eventos y boletos

app.get('/eventos', async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    try {
        const [eventos] = await db.execute(`
            SELECT Id_Evento, Nombre, DATE_FORMAT(Fecha, '%Y-%m-%d') AS Fecha,
                   TIME_FORMAT(Hora, '%H:%i:%s') AS Hora, Recinto, Capacidad
            FROM Evento ORDER BY Id_Evento
        `);
        res.json(eventos);
    } catch (error) {
        console.error('Error al consultar eventos:', error.code);
        res.status(500).json({ mensaje: 'No se pudieron consultar los eventos' });
    }
});

// Consulta los boletos disponibles del evento indicado en la dirección.
// El catálogo de boletos excluye compras confirmadas y reservas activas que siguen vigentes.
app.get('/eventos/:id/boletos', async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    const idEvento = Number(req.params.id);

    if (!esEnteroPositivo(idEvento)) {
        return res.status(400).json({ mensaje: 'El identificador del evento debe ser un entero positivo' });
    }

    try {
        const [eventos] = await db.execute('SELECT Id_Evento FROM Evento WHERE Id_Evento = ?', [idEvento]);
        if (eventos.length === 0) {
            return res.status(404).json({ mensaje: 'El evento no existe' });
        }

        const [boletos] = await db.execute(`
            SELECT b.Id_Boleto, b.Id_Evento, b.Tipo, b.Precio, DATE_FORMAT(b.Fecha_Emision, '%Y-%m-%d %H:%i:%s') AS Fecha_Emision,
        (SELECT COUNT(*) FROM Boleto anterior WHERE anterior.Id_Evento = b.Id_Evento AND anterior.Id_Boleto <= b.Id_Boleto) AS Numero_Boleto
        FROM Boleto b
           WHERE b.Id_Evento = ?
              AND NOT EXISTS (SELECT 1 FROM compra c WHERE c.Id_Boleto = b.Id_Boleto AND c.Estado_Compra = 'CONFIRMADA')
              AND NOT EXISTS (SELECT 1 FROM reserva r WHERE r.Id_Boleto = b.Id_Boleto AND r.Estado = 'ACTIVA' AND r.Fecha_Vencimiento > CURRENT_TIMESTAMP(3))
            ORDER BY b.Id_Boleto
        `, [idEvento]);

        res.json({ Id_Evento: idEvento, Total_Boletos: boletos.length, Boletos: boletos });
    } catch (error) {
        console.error('Error al consultar boletos:', error.code);
        res.status(500).json({ mensaje: 'No se pudieron consultar los boletos' });
    }
});

// Registro e inicio de sesión

app.options('/usuarios', responderPreflight('POST, OPTIONS', 'Content-Type'));

// Registra un usuario y protege su contraseña antes de guardarla.
// El registro valida los datos de entrada y guarda un hash de la contraseña con bcrypt.
app.post('/usuarios', async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    const { nombre, email, contraseña } = req.body || {};
    if (typeof nombre !== 'string' || typeof email !== 'string' || typeof contraseña !== 'string') {
        return res.status(400).json({ mensaje: 'Debes enviar nombre, email y contraseña como texto' });
    }

    const nombreLimpio = nombre.trim();
    const emailLimpio = email.trim().toLowerCase();

    if (nombreLimpio.length === 0 || nombreLimpio.length > 100 || emailLimpio.length > 250 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailLimpio)) {
        return res.status(400).json({ mensaje: 'Revisa el nombre y el correo' });
    }

    if (contraseña.length < 8 || Buffer.byteLength(contraseña, 'utf8') > 72) {
        return res.status(400).json({ mensaje: 'La contraseña debe tener al menos 8 caracteres y no superar 72 bytes' });
    }

    try {
        const hash = await bcrypt.hash(contraseña, 12);
        const [resultado] = await db.execute(
            `INSERT INTO Usuario (Nombre, Email, \`Contraseña\`) VALUES (?, ?, ?)`,
            [nombreLimpio, emailLimpio, hash]
        );

        return res.status(201).json({
            mensaje: 'Usuario registrado correctamente',
            Id_Usuario: resultado.insertId,
            Nombre: nombreLimpio,
            Email: emailLimpio
        });
    } catch (error) {
        if (error.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({ mensaje: 'El correo ya está registrado' });
        }
        console.error('Error al registrar usuario:', error.code);
        return res.status(500).json({ mensaje: 'No se pudo registrar el usuario' });
    }
});

app.options('/login', responderPreflight('POST, OPTIONS', 'Content-Type'));

// Valida credenciales y bloqueo; si procede, crea una sesión y devuelve un token.
// El login comprueba la contraseña y el bloqueo de la cuenta antes de crear una sesión.
app.post('/login', async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');

    const { email, contraseña } = req.body || {};

    if (
        typeof email !== 'string' ||
        typeof contraseña !== 'string'
    ) {
        return res.status(400).json({
            mensaje: 'Debes enviar email y contraseña como texto'
        });
    }

    const emailLimpio = email.trim().toLowerCase();
    let conexion;

    try {
        const [usuarios] = await db.execute(
            `SELECT
                Id_Usuario,
                Nombre,
                \`Contraseña\` AS Hash_Contrasena
             FROM Usuario
             WHERE Email = ?`,
            [emailLimpio]
        );

        if (usuarios.length === 0) {
            return res.status(401).json({
                mensaje: 'Correo o contraseña incorrectos'
            });
        }

        const usuario = usuarios[0];

        const coincide = await bcrypt.compare(
            contraseña,
            usuario.Hash_Contrasena
        );

        if (!coincide) {
            return res.status(401).json({
                mensaje: 'Correo o contraseña incorrectos'
            });
        }

        conexion = await db.getConnection();
        await conexion.beginTransaction();

        // Coordina el inicio de sesión con la activación del bloqueo.
        const [estado] = await conexion.execute(
            `SELECT
                Bloqueado_Hasta,
                CASE
                    WHEN Bloqueado_Hasta > CURRENT_TIMESTAMP(3)
                    THEN CEIL(
                        TIMESTAMPDIFF(
                            MICROSECOND,
                            CURRENT_TIMESTAMP(3),
                            Bloqueado_Hasta
                        ) / 1000000
                    )
                    ELSE 0
                END AS Segundos_Restantes
             FROM Usuario
             WHERE Id_Usuario = ?
             FOR UPDATE`,
            [usuario.Id_Usuario]
        );

        if (estado.length === 0) {
            await conexion.rollback();

            return res.status(401).json({
                mensaje: 'El usuario ya no está disponible'
            });
        }

        const segundosRestantes = Number(
            estado[0].Segundos_Restantes
        );

        if (segundosRestantes > 0) {
            await conexion.rollback();

            res.setHeader('Retry-After', String(segundosRestantes));

            return res.status(403).json({
                codigo: 'BLOQUEO_TEMPORAL',
                mensaje: 'Debes esperar a que termine el bloqueo',
                Bloqueado_Hasta: estado[0].Bloqueado_Hasta,
                Segundos_Restantes: segundosRestantes
            });
        }

        // Finaliza los registros de bloqueo cuyo tiempo ya terminó.
        await conexion.execute(
            `UPDATE mitigacion m
             JOIN analisis_comportamiento a
               ON a.Id_Analisis = m.Id_Analisis
             JOIN Sesion s
               ON s.Id_Sesion = a.Id_Sesion
             SET m.Estado = 'FINALIZADA',
                 m.Resultado =
                     'Bloqueo cumplido. Se permite un nuevo inicio de sesión'
             WHERE s.Id_Usuario = ?
               AND m.Tipo_Mitigacion = 'BLOQUEO_TEMPORAL'
               AND m.Estado = 'ACTIVA'
               AND m.Fecha_Fin <= CURRENT_TIMESTAMP(3)`,
            [usuario.Id_Usuario]
        );

        // Un bloqueo vencido ya no impide crear una sesión nueva.
        await conexion.execute(
            `UPDATE Usuario
             SET Bloqueado_Hasta = NULL
             WHERE Id_Usuario = ?
               AND Bloqueado_Hasta <= CURRENT_TIMESTAMP(3)`,
            [usuario.Id_Usuario]
        );

        // Los 32 bytes aleatorios producen un token hexadecimal de 64 caracteres. La sesión se crea con vigencia de una hora.
        const token = crypto.randomBytes(32).toString('hex');

        const tokenHash = calcularHashToken(token);

        const [resultado] = await conexion.execute(
            `INSERT INTO Sesion (
                Id_Usuario,
                Estado,
                Contraseña,
                Fecha_Vencimiento
             ) VALUES (
                ?,
                'ACTIVA',
                ?,
                DATE_ADD(CURRENT_TIMESTAMP(3), INTERVAL 1 HOUR)
             )`,
            [usuario.Id_Usuario, tokenHash]
        );

        await conexion.commit();

        return res.status(200).json({
            mensaje: 'Inicio de sesión correcto',
            Id_Usuario: usuario.Id_Usuario,
            Nombre: usuario.Nombre,
            Id_Sesion: resultado.insertId,
            token,
            tipo_token: 'Bearer',
            expira_en_segundos: 3600
        });

    } catch (error) {
        if (conexion) {
            await conexion.rollback().catch(() => {});
        }

        console.error(
            'Error al iniciar sesión:',
            error.code || error.name
        );

        return res.status(500).json({
            mensaje: 'No se pudo iniciar sesión'
        });

    } finally {
        if (conexion) conexion.release();
    }
});

// Reservas y compras simuladas

app.options('/reservas', responderPreflight('POST, OPTIONS', 'Content-Type, Authorization'));

// Tras el análisis de comportamiento, valida disponibilidad y crea una reserva temporal.
// Si el detector llama a next(), comienza la transacción que comprueba disponibilidad y crea la reserva.
app.post('/reservas', detectorBots, async (req, res) => {
    const fechaSolicitud = new Date();
    res.setHeader('Access-Control-Allow-Origin', '*');

    const token = leerTokenBearer(req);

    if (!token) {
        return res.status(401).json({ mensaje: 'Debes iniciar sesión' });
    }

    const idBoleto = req.body?.Id_Boleto;
    if (!esEnteroPositivo(idBoleto)) {
        return res.status(400).json({ mensaje: 'Id_Boleto debe ser un entero positivo' });
    }

    const tokenHash = calcularHashToken(token);

    let conexion;
    let idSesionRegistro = null;

    try {
        conexion = await db.getConnection();
        await conexion.beginTransaction();

        const [sesiones] = await conexion.execute(
            `SELECT Id_Sesion FROM Sesion WHERE Contraseña = ? AND Estado = 'ACTIVA' AND Fecha_Vencimiento > CURRENT_TIMESTAMP(3) FOR UPDATE`,
            [tokenHash]
        );

        if (sesiones.length === 0) {
            await conexion.rollback();
            return res.status(401).json({ mensaje: 'La sesión no es válida o ha vencido' });
        }
        idSesionRegistro = sesiones[0].Id_Sesion;

        // Bloquea el boleto de forma segura para evitar condiciones de carrera (Race Conditions)
        const [boletos] = await conexion.execute(
            `SELECT Id_Boleto FROM Boleto WHERE Id_Boleto = ? FOR UPDATE`,
            [idBoleto]
        );

        if (boletos.length === 0) {
            await conexion.rollback();
            return res.status(404).json({ mensaje: 'El boleto no existe' });
        }

        // Se comprueba la compra confirmada antes de revisar reservas, porque un boleto vendido ya no está disponible.
        const [compras] = await conexion.execute(
            `SELECT Id_Compra FROM compra WHERE Id_Boleto = ? AND Estado_Compra = 'CONFIRMADA' FOR UPDATE`,
            [idBoleto]
        );

        if (compras.length > 0) {
            await conexion.rollback();
            return res.status(409).json({ mensaje: 'El boleto ya está vendido' });
        }

        await conexion.execute(
            `UPDATE reserva SET Estado = 'EXPIRADA' WHERE Id_Boleto = ? AND Estado = 'ACTIVA' AND Fecha_Vencimiento <= CURRENT_TIMESTAMP(3)`,
            [idBoleto]
        );

        // Una vez marcadas las reservas vencidas, cualquier reserva activa restante impide reservar ese boleto.
        const [reservas] = await conexion.execute(
            `SELECT Id_Reserva FROM reserva WHERE Id_Boleto = ? AND Estado = 'ACTIVA' FOR UPDATE`,
            [idBoleto]
        );

        if (reservas.length > 0) {
            await conexion.rollback();
            return res.status(409).json({ mensaje: 'El boleto ya está reservado' });
        }

        const [resultado] = await conexion.execute(
            `INSERT INTO reserva (Id_Sesion, Id_Boleto, Fecha_Vencimiento) VALUES (?, ?, DATE_ADD(CURRENT_TIMESTAMP(3), INTERVAL 5 MINUTE))`,
            [idSesionRegistro, idBoleto]
        );

        await conexion.commit();

        // Registro de comportamiento no bloqueante (Fire-and-forget asíncrono)
        registrarSolicitud({
            idSesion: idSesionRegistro,
            tipoAccion: 'INTENTO_RESERVA',
            fechaHora: fechaSolicitud,
            ruta: req.path,
            metodo: req.method,
            codigoHTTP: 201,
            idBoleto
        });

        return res.status(201).json({
            mensaje: 'Boleto reservado durante 5 minutos',
            Id_Reserva: resultado.insertId,
            Id_Boleto: idBoleto,
            Estado: 'ACTIVA'
        });
    } catch (error) {
        if (conexion) await conexion.rollback();
        console.error('Error al reservar:', error.code || error.name);

        if (idSesionRegistro) {
            registrarSolicitud({
                idSesion: idSesionRegistro,
                tipoAccion: 'INTENTO_RESERVA',
                fechaHora: fechaSolicitud,
                ruta: req.path,
                metodo: req.method,
                codigoHTTP: 500,
                idBoleto
            });
        }

        return res.status(500).json({ mensaje: 'No se pudo realizar la reserva' });
    } finally {
        if (conexion) conexion.release();
    }
});

app.options('/compras', responderPreflight('POST, OPTIONS', 'Content-Type, Authorization'));

// Valida la reserva de la sesión y registra la compra simulada cuando corresponde.
// El cliente envía Id_Reserva. La ruta obtiene de esa reserva el boleto y verifica que pertenezca a la sesión.
app.post('/compras', detectorBots, async (req, res) => {
    const fechaSolicitud = new Date();
    res.setHeader('Access-Control-Allow-Origin', '*');

    const token = leerTokenBearer(req);

    if (!token) {
        return res.status(401).json({ mensaje: 'Debes iniciar sesión' });
    }

    const idReserva = req.body?.Id_Reserva;
    if (!esEnteroPositivo(idReserva)) {
        return res.status(400).json({ mensaje: 'Id_Reserva debe ser un entero positivo' });
    }

    const tokenHash = calcularHashToken(token);

    let conexion;
    let idSesionRegistro = null;
    let idBoletoRegistro = null;

    try {
        conexion = await db.getConnection();
        await conexion.beginTransaction();

        const [sesiones] = await conexion.execute(
            `SELECT Id_Sesion FROM Sesion WHERE Contraseña = ? AND Estado = 'ACTIVA' AND Fecha_Vencimiento > CURRENT_TIMESTAMP(3) FOR UPDATE`,
            [tokenHash]
        );

        if (sesiones.length === 0) {
            await conexion.rollback();
            return res.status(401).json({ mensaje: 'La sesión no es válida o ha vencido' });
        }

        idSesionRegistro = sesiones[0].Id_Sesion;

        // El filtro por Id_Sesion impide confirmar la reserva de otra sesión aunque se conozca su identificador.
        const [reservas] = await conexion.execute(
            `SELECT Id_Boleto FROM reserva WHERE Id_Reserva = ? AND Id_Sesion = ?`,
            [idReserva, idSesionRegistro]
        );

        if (reservas.length === 0) {
            await conexion.rollback();
            conexion.release();
            conexion = null;

            const detectado = await registrarCompraInvalida(
                idSesionRegistro
            );

            return res.status(detectado ? 429 : 404).json({
                mensaje: detectado
                    ? 'Patrón de compras reiteradas sin reserva válida'
                    : 'La reserva no existe para tu sesión'
            });
        }

        idBoletoRegistro = reservas[0].Id_Boleto;

        await conexion.execute(
            `SELECT Id_Boleto FROM Boleto WHERE Id_Boleto = ? FOR UPDATE`,
            [idBoletoRegistro]
        );

        const [actualizacion] = await conexion.execute(
            `UPDATE reserva SET Estado = 'CONFIRMADA' WHERE Id_Reserva = ? AND Id_Sesion = ? AND Estado = 'ACTIVA' AND Fecha_Vencimiento > CURRENT_TIMESTAMP(3)`,
            [idReserva, idSesionRegistro]
        );

        // Si el UPDATE no modifica una fila, la reserva no se pudo confirmar y la transacción se revierte.
        if (actualizacion.affectedRows !== 1) {
            await conexion.rollback();
            conexion.release();
            conexion = null;

            const detectado = await registrarCompraInvalida(
                idSesionRegistro
            );

            return res.status(detectado ? 429 : 409).json({
                mensaje: detectado
                    ? 'Patrón de compras reiteradas sin reserva válida'
                    : 'La reserva ya venció o no está activa'
            });
        }

        const [resultado] = await conexion.execute(
            `INSERT INTO compra (Id_Sesion, Id_Boleto, Id_Reserva, Estado_Compra) VALUES (?, ?, ?, 'CONFIRMADA')`,
            [idSesionRegistro, idBoletoRegistro, idReserva]
        );

        await conexion.commit();

        // Registra la operación sin retrasar la respuesta al comprador.
        registrarSolicitud({
            idSesion: idSesionRegistro,
            tipoAccion: 'INTENTO_COMPRA',
            fechaHora: fechaSolicitud,
            ruta: req.path,
            metodo: req.method,
            codigoHTTP: 201,
            idBoleto: idBoletoRegistro
        });

        return res.status(201).json({
            mensaje: 'Compra simulada confirmada',
            Id_Compra: resultado.insertId,
            Id_Reserva: idReserva,
            Id_Boleto: idBoletoRegistro,
            Estado_Compra: 'CONFIRMADA'
        });
    } catch (error) {
        if (conexion) await conexion.rollback();
        console.error('Error al comprar:', error.code || error.name);

        if (idSesionRegistro) {
            registrarSolicitud({
                idSesion: idSesionRegistro,
                tipoAccion: 'INTENTO_COMPRA',
                fechaHora: fechaSolicitud,
                ruta: req.path,
                metodo: req.method,
                codigoHTTP: 500,
                idBoleto: idBoletoRegistro
            });
        }

        return res.status(500).json({ mensaje: 'No se pudo confirmar la compra' });
    } finally {
        if (conexion) conexion.release();
    }
});

// Detección de navegación rápida

app.options('/navegacion', responderPreflight('POST, OPTIONS', 'Content-Type, Authorization'));

// Patrón 3: analiza cambios rápidos entre vistas y puede agregar puntos de sospecha.
app.post('/navegacion', async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');

    const token = leerTokenBearer(req);

    if (!token) {
        return res.status(401).json({
            mensaje: 'Debes iniciar sesión con un token válido'
        });
    }

    const vista = req.body?.Vista;

    if (!['CATALOGO', 'BOLETOS'].includes(vista)) {
        return res.status(400).json({
            mensaje: 'Vista no válida'
        });
    }

    let conexion;
    let estado;
    let marcaRegistro;

    try {
        const tokenHash = calcularHashToken(token);

        const [sesiones] = await db.execute(
            `SELECT Id_Sesion FROM Sesion
             WHERE Contraseña = ?
               AND Estado = 'ACTIVA'
               AND Fecha_Vencimiento > CURRENT_TIMESTAMP(3)`,
            [tokenHash]
        );

        if (sesiones.length === 0) {
            return res.status(401).json({
                mensaje: 'La sesión no es válida o ha vencido'
            });
        }

        const idSesion = sesiones[0].Id_Sesion;
        if (await sesionTieneRetoAprobado(db, idSesion)) {
            return res.json({
                mensaje: 'Navegación permitida. Sesión con reto aprobado',
                detectado: false
            });
        }
        const ahora = Date.now();

        estado = navegacionPorSesion.get(idSesion);

        if (!estado) {
            estado = {
                vista: null,
                momento: null,
                cambios: [],
                ultimoRegistro: null
            };
            navegacionPorSesion.set(idSesion, estado);
        }

        // Repetir la misma vista no representa un cambio.
        if (estado.vista === vista) {
            return res.json({ mensaje: 'Sin cambio de vista' });
        }

        // La primera vista establece una referencia. Solo cuentan los cambios entre vistas distintas de menos de 500 ms.
        const anterior = estado.momento;

        if (
            anterior !== null &&
            ahora - anterior >= 0 &&
            ahora - anterior < 500
        ) {
            estado.cambios.push({
                inicio: anterior,
                fin: ahora
            });

            if (estado.cambios.length > 3) {
                estado.cambios.shift();
            }
        } else {
            estado.cambios = [];
        }

        estado.vista = vista;
        estado.momento = ahora;

        // Cuatro avisos pueden formar tres cambios. El aporte de 15 puntos tiene una pausa de 10 s entre registros.
        const detectado = estado.cambios.length === 3;
        const puedeRegistrar = estado.ultimoRegistro === null ||
            ahora - estado.ultimoRegistro >= 10000;

        if (!detectado || !puedeRegistrar) {
            return res.json({
                mensaje: 'Cambio de vista recibido',
                detectado
            });
        }

        const inicio = estado.cambios[0].inicio;
        marcaRegistro = ahora;
        estado.ultimoRegistro = marcaRegistro;

        conexion = await db.getConnection();
        await conexion.beginTransaction();

        // Usa el mismo bloqueo que los otros patrones.
        await conexion.execute(
            'SELECT Id_Sesion FROM Sesion WHERE Id_Sesion = ? FOR UPDATE',
            [idSesion]
        );

        const acumulada = await obtenerPuntaje(conexion, idSesion) + 15;
        // Frecuencia de los cuatro avisos de vista observados.
        const frecuencia = 4 / ((ahora - inicio) / 1000 || 0.001);

        await guardarAnalisis(conexion, {
            idSesion,
            inicio: new Date(inicio),
            fin: new Date(ahora),
            total: 4,
            patron: 'NAVEGACION_RAPIDA',
            frecuencia: frecuencia,
            puntos: 15,
            acumulada
        });

        await conexion.commit();
        if (acumulada >= 100) {
            conexion.release();
            conexion = null;

            const bloqueo = await activarBloqueoTemporal(idSesion);

            if (!bloqueo) {
                return res.status(401).json({
                    mensaje: 'La sesión ya no está activa. Inicia sesión nuevamente'
                });
            }

            return res.status(403).json({
                codigo: 'BLOQUEO_TEMPORAL',
                mensaje: 'Usuario bloqueado durante cinco minutos por riesgo alto',
                Bloqueado_Hasta: bloqueo.Bloqueado_Hasta,
                Puntuacion_Acumulada: acumulada,
                Requiere_Nuevo_Login: true
            });
        }

        return res.json({
            mensaje: 'Navegación rápida detectada y registrada',
            detectado: true,
            Puntuacion: 15,
            Puntuacion_Acumulada: acumulada
        });

    } catch (error) {
        if (conexion) {
            await conexion.rollback().catch(() => {});
        }

        if (
            estado &&
            marcaRegistro !== undefined &&
            estado.ultimoRegistro === marcaRegistro
        ) {
            estado.ultimoRegistro = null;
        }

        console.error(
            'Error al registrar navegación:',
            error.code || error.name
        );

        return res.status(500).json({
            mensaje: 'No se pudo procesar la navegación'
        });

    } finally {
        if (conexion) conexion.release();
    }
});

// Consulta y respuesta del reto visual

app.options('/retos/:id', responderPreflight('GET, OPTIONS', 'Content-Type, Authorization'));

// Entrega el reto de la sesión sin incluir la respuesta correcta.
// La consulta devuelve el reto de la sesión con sus opciones e intentos restantes. La opción correcta queda en MySQL.
app.get('/retos/:id', async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Cache-Control', 'no-store');

    const token = leerTokenBearer(req);

    if (!token) {
        return res.status(401).json({
            mensaje: 'Debes iniciar sesión con un token válido'
        });
    }

    const idReto = Number(req.params.id);

    if (!esEnteroPositivo(idReto)) {
        return res.status(400).json({
            mensaje: 'El identificador del reto no es válido'
        });
    }

    try {
        const tokenHash = calcularHashToken(token);

        const [sesiones] = await db.execute(
            `SELECT Id_Sesion
             FROM Sesion
             WHERE Contraseña = ?
               AND Estado = 'ACTIVA'
               AND Fecha_Vencimiento > CURRENT_TIMESTAMP(3)`,
            [tokenHash]
        );

        if (sesiones.length === 0) {
            return res.status(401).json({
                mensaje: 'La sesión no es válida o ha vencido'
            });
        }

        const [retos] = await db.execute(
            `SELECT
                r.Id_Reto,
                r.Tipo_Reto,
                r.Resultado,
                r.Datos_Reto,
                r.Fecha_Vencimiento,
                r.Intentos_Fallidos,
                r.Max_Intentos,
                r.Fecha_Vencimiento <= CURRENT_TIMESTAMP(3) AS Vencido
             FROM reto r
             JOIN mitigacion m
               ON m.Id_Mitigacion = r.Id_Mitigacion
             JOIN analisis_comportamiento a
               ON a.Id_Analisis = m.Id_Analisis
             WHERE r.Id_Reto = ?
               AND a.Id_Sesion = ?`,
            [idReto, sesiones[0].Id_Sesion]
        );

        if (retos.length === 0) {
            return res.status(404).json({
                mensaje: 'El reto no existe para tu sesión'
            });
        }

        const reto = retos[0];

        if (reto.Resultado !== 'PENDIENTE') {
            return res.status(409).json({
                mensaje: 'El reto ya no está pendiente',
                Resultado: reto.Resultado
            });
        }

        if (Number(reto.Vencido) === 1) {
            return res.status(410).json({
                mensaje: 'El reto ha vencido'
            });
        }

        if (reto.Intentos_Fallidos >= reto.Max_Intentos) {
            return res.status(409).json({
                mensaje: 'El reto agotó sus intentos'
            });
        }

        const datos = typeof reto.Datos_Reto === 'string'
            ? JSON.parse(reto.Datos_Reto)
            : reto.Datos_Reto;

        return res.json({
            Id_Reto: reto.Id_Reto,
            Tipo_Reto: reto.Tipo_Reto,
            Fecha_Vencimiento: reto.Fecha_Vencimiento,
            Intentos_Restantes:
                reto.Max_Intentos - reto.Intentos_Fallidos,
            datos
        });

    } catch (error) {
        console.error(
            'Error al consultar reto:',
            error.code || error.name
        );

        return res.status(500).json({
            mensaje: 'No se pudo consultar el reto'
        });
    }
});

app.options('/retos/:id/responder', responderPreflight('POST, OPTIONS', 'Content-Type, Authorization'));

// Valida la respuesta; al agotar intentos registra el patrón 7 y sus 50 puntos.
// La respuesta al reto se valida y se guarda en una transacción antes de intentar una mitigación adicional.
app.post('/retos/:id/responder', async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Cache-Control', 'no-store');

    const token = leerTokenBearer(req);

    if (!token) {
        return res.status(401).json({
            mensaje: 'Debes iniciar sesión con un token válido'
        });
    }

    const idReto = Number(req.params.id);
    const idOpcion = req.body?.Id_Opcion;

    if (!esEnteroPositivo(idReto)) {
        return res.status(400).json({
            mensaje: 'El identificador del reto no es válido'
        });
    }

    if (typeof idOpcion !== 'string' || idOpcion.length > 100) {
        return res.status(400).json({
            mensaje: 'Debes enviar Id_Opcion como texto'
        });
    }

    let conexion;

    try {
        const tokenHash = calcularHashToken(token);

        conexion = await db.getConnection();
        await conexion.beginTransaction();

        // Usa el mismo orden de bloqueo que los otros procesos.
        const [sesiones] = await conexion.execute(
            `SELECT Id_Sesion
             FROM Sesion
             WHERE Contraseña = ?
               AND Estado = 'ACTIVA'
               AND Fecha_Vencimiento > CURRENT_TIMESTAMP(3)
             FOR UPDATE`,
            [tokenHash]
        );

        if (sesiones.length === 0) {
            await conexion.rollback();

            return res.status(401).json({
                mensaje: 'La sesión no es válida o ha vencido'
            });
        }

        const [retos] = await conexion.execute(
            `SELECT
                r.Id_Mitigacion,
                r.Resultado,
                r.Datos_Reto,
                r.Respuesta_Correcta,
                r.Intentos_Fallidos,
                r.Max_Intentos,
                r.Fecha_Vencimiento <= CURRENT_TIMESTAMP(3) AS Vencido
             FROM reto r
             JOIN mitigacion m
               ON m.Id_Mitigacion = r.Id_Mitigacion
             JOIN analisis_comportamiento a
               ON a.Id_Analisis = m.Id_Analisis
             WHERE r.Id_Reto = ?
               AND a.Id_Sesion = ?
             FOR UPDATE`,
            [idReto, sesiones[0].Id_Sesion]
        );

        if (retos.length === 0) {
            await conexion.rollback();

            return res.status(404).json({
                mensaje: 'El reto no existe para tu sesión'
            });
        }

        const reto = retos[0];

        if (reto.Resultado !== 'PENDIENTE') {
            await conexion.rollback();

            return res.status(409).json({
                mensaje: 'El reto ya no está pendiente',
                Resultado: reto.Resultado
            });
        }

        if (Number(reto.Vencido) === 1) {
            await conexion.execute(
                `UPDATE reto
                 SET Resultado = 'EXPIRADO'
                 WHERE Id_Reto = ?`,
                [idReto]
            );

            await conexion.execute(
                `UPDATE mitigacion
                 SET Estado = 'FINALIZADA',
                     Resultado = 'El reto venció sin resolverse',
                     Fecha_Fin = CURRENT_TIMESTAMP(3)
                 WHERE Id_Mitigacion = ?`,
                [reto.Id_Mitigacion]
            );

            await conexion.commit();

            return res.status(410).json({
                mensaje: 'El reto ha vencido'
            });
        }

        if (reto.Intentos_Fallidos >= reto.Max_Intentos) {
            await conexion.rollback();

            return res.status(409).json({
                mensaje: 'El reto agotó sus intentos'
            });
        }

        const datos = typeof reto.Datos_Reto === 'string'
            ? JSON.parse(reto.Datos_Reto)
            : reto.Datos_Reto;

        // Un identificador de opción ajeno al reto devuelve 400 antes de incrementar Intentos_Fallidos.
        const opcionExiste = datos.opciones.some(
            opcion => opcion.id === idOpcion
        );

        if (!opcionExiste) {
            await conexion.rollback();

            return res.status(400).json({
                mensaje: 'La opción no pertenece a este reto'
            });
        }

        // Una opción correcta aprueba el reto y finaliza su mitigación. No se agregan puntos por esta respuesta.
        if (idOpcion === reto.Respuesta_Correcta) {
            await conexion.execute(
                `UPDATE reto
                 SET Resultado = 'APROBADO',
                     Fecha_Resolucion = CURRENT_TIMESTAMP(3)
                 WHERE Id_Reto = ?`,
                [idReto]
            );

            await conexion.execute(
                `UPDATE mitigacion
                 SET Estado = 'FINALIZADA',
                     Resultado = 'Reto aprobado',
                     Fecha_Fin = CURRENT_TIMESTAMP(3)
                 WHERE Id_Mitigacion = ?`,
                [reto.Id_Mitigacion]
            );

            await conexion.commit();

            return res.json({
                mensaje: 'Respuesta correcta. Reto aprobado',
                Resultado: 'APROBADO'
            });
        }

        // Solo se suma un fallo al recibir una opción válida pero incorrecta. Max_Intentos se lee de MySQL.
        const fallidos = Number(reto.Intentos_Fallidos) + 1;
        const agotado = fallidos >= Number(reto.Max_Intentos);

        await conexion.execute(
            `UPDATE reto
             SET Intentos_Fallidos = ?,
                 Resultado = ?,
                 Fecha_Resolucion =
                     CASE WHEN ? = 1
                          THEN CURRENT_TIMESTAMP(3)
                          ELSE NULL END
             WHERE Id_Reto = ?`,
            [
                fallidos,
                agotado ? 'FALLIDO' : 'PENDIENTE',
                agotado ? 1 : 0,
                idReto
            ]
        );

        // Los 50 puntos se registran cuando el reto agota sus intentos, no con cada error.
        if (agotado) {
            const idSesion = sesiones[0].Id_Sesion;

            const puntos = 50;
            const acumulada = await obtenerPuntaje(conexion, idSesion) + puntos;

            const nivel = obtenerNivelRiesgo(acumulada);

            await conexion.execute(
                `INSERT INTO analisis_comportamiento (
                    Id_Sesion,
                    Inicio_Ventana,
                    Fin_Ventana,
                    Total_Solicitudes,
                    Patron_Detectado,
                    Nivel_Sospecha,
                    Frecuencia_Acciones,
                    Puntuacion,
                    Puntuacion_Acumulada
                )
                SELECT
                    ?,
                    Fecha_Creacion,
                    CURRENT_TIMESTAMP(3),
                    Intentos_Fallidos,
                    'RETO_VALIDACION_FALLIDO',
                    ?,
                    Intentos_Fallidos / GREATEST(
                        TIMESTAMPDIFF(
                            MICROSECOND,
                            Fecha_Creacion,
                            CURRENT_TIMESTAMP(3)
                        ) / 1000000,
                        0.001
                    ),
                    ?,
                    ?
                FROM reto
                WHERE Id_Reto = ?`,
                [idSesion, nivel, puntos, acumulada, idReto]
            );
            await conexion.execute(
                `UPDATE mitigacion
                 SET Estado = 'FALLIDA',
                     Resultado = 'Se agotaron los intentos del reto',
                     Fecha_Fin = CURRENT_TIMESTAMP(3)
                 WHERE Id_Mitigacion = ?`,
                [reto.Id_Mitigacion]
            );
        }

        await conexion.commit();

        if (agotado) {
            // Los puntos y el resultado del reto ya quedaron guardados.
            conexion.release();
            conexion = null;

            // El bloqueo se intenta después de confirmar el resultado y liberar la conexión usada para responder el reto.
            const bloqueo = await activarBloqueoTemporal(
                sesiones[0].Id_Sesion
            );

            if (!bloqueo) {
                return res.status(409).json({
                    mensaje: 'El reto quedó fallido, pero la sesión ya no está activa',
                    Resultado: 'FALLIDO',
                    Intentos_Restantes: 0
                });
            }

            return res.status(403).json({
                codigo: 'BLOQUEO_TEMPORAL',
                mensaje: 'Reto fallido. Usuario bloqueado durante cinco minutos',
                Resultado: 'FALLIDO',
                Intentos_Restantes: 0,
                Bloqueado_Hasta: bloqueo.Bloqueado_Hasta,
                Requiere_Nuevo_Login: true
            });
        }

        return res.status(agotado ? 403 : 422).json({
            mensaje: agotado
                ? 'Reto fallido. Agotaste los intentos'
                : 'Respuesta incorrecta. Intenta nuevamente',
            Resultado: agotado ? 'FALLIDO' : 'PENDIENTE',
            Intentos_Restantes: Math.max(
                0,
                Number(reto.Max_Intentos) - fallidos
            )
        });

    } catch (error) {
        if (conexion) {
            await conexion.rollback().catch(() => {});
        }

        console.error(
            'Error al responder reto:',
            error.code || error.name
        );

        return res.status(500).json({
            mensaje: 'No se pudo comprobar la respuesta'
        });

    } finally {
        if (conexion) conexion.release();
    }
});

// Inicio del servidor

// Comprueba la conexión a MySQL antes de iniciar el servidor HTTP.
async function iniciarServidor() {
    try {
        await db.execute('SELECT 1');
        console.log('Conexión con MySQL correcta');
        app.listen(PORT, () => {
            console.log(`Servidor disponible en http://localhost:${PORT}`);
        });
    } catch (error) {
        console.error('No se pudo conectar con MySQL:', error.code);
        await db.end();
        process.exitCode = 1;
    }
}

iniciarServidor();