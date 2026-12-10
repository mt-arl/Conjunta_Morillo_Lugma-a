const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, randomBytes } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { Client } = require('pg');
const request = require('supertest');
const argon2 = require('argon2');

const enabled = process.env.RUN_DB_TESTS === '1';
const database = 'msusers_test_' + randomUUID().replaceAll('-', '');
const password = randomBytes(18).toString('base64url');
const productServiceToken = randomBytes(32).toString('hex');
const orderServiceToken = randomBytes(32).toString('hex');

const dbConfig = {
  host: process.env.TEST_DB_HOST || '127.0.0.1',
  port: Number(process.env.TEST_DB_PORT || 5432),
  user: process.env.TEST_DB_USER,
  password: process.env.TEST_DB_PASSWORD,
};

let app,
  ds,
  tls,
  created = false,
  admin,
  operador,
  cliente,
  adminToken,
  operadorToken,
  clienteToken,
  role,
  user;

const api = (method, path, token) => {
  const r = request(app.getHttpServer())[method]('/api/v1' + path);
  return token ? r.auth(token, { type: 'bearer' }) : r;
};

const internal = (
  token,
  action = 'products.update',
  extra = {},
  credential = productServiceToken,
) =>
  request('https://127.0.0.1:' + tls.address().port)
    .post('/internal/authorization/check')
    .ca(readFileSync('secrets/ca.crt'))
    .set('X-Service-Token', credential)
    .send({ subject_token: token, action, ...extra });

const run = (name, fn) => {
  void test(name, { skip: !enabled }, fn);
};

before(async () => {
  if (!enabled) return;
  const c = new Client({ ...dbConfig, database: 'postgres' });
  await c.connect();
  try {
    await c.query(`CREATE DATABASE "${database}"`);
    created = true;
  } finally {
    await c.end();
  }
  Object.assign(process.env, {
    NODE_ENV: 'test',
    DB_HOST: dbConfig.host,
    DB_PORT: String(dbConfig.port),
    DB_USERNAME: dbConfig.user,
    DB_PASSWORD: dbConfig.password,
    DB_DATABASE: database,
    DB_SSL: 'false',
    PRODUCT_SERVICE_TOKEN: productServiceToken,
    ORDER_SERVICE_TOKEN: orderServiceToken,
    JWT_PRIVATE_KEY_PATH: 'secrets/jwt-private.pem',
    JWT_PUBLIC_KEY_PATH: 'secrets/jwt-public.pem',
    JWT_ISSUER: 'user-service',
    JWT_AUDIENCE: 'secure-shop-api',
    RATE_LIMIT_MAX: '1000',
    RATE_LIMIT_TTL_MS: '60000',
    RATE_LIMIT_BLOCK_MS: '60000',
  });
  ds = require('../dist/database/data-source.js').default;
  await ds.initialize();
  await ds.runMigrations();
  for (const [i, username, name] of [
    [1, 'testadmin', 'ADMIN'],
    [2, 'testoperador', 'OPERADOR'],
    [3, 'testcliente', 'CLIENTE'],
  ]) {
    const r = (
      await ds.query(
        'INSERT INTO roles (name,description) VALUES ($1,$2) RETURNING id',
        [name, 'Rol para pruebas ' + name],
      )
    )[0];
    const u = (
      await ds.query(
        'INSERT INTO users (cedula,nombres,apellidos,fecha_nacimiento,username,email,telefono,password_hash) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id',
        [
          '100000000' + i,
          'Nombre',
          'Apellido',
          '1990-05-15',
          username,
          username + '@secureshop.ec',
          '090000000' + i,
          await argon2.hash(password),
        ],
      )
    )[0];
    await ds.query('INSERT INTO user_roles (user_id,role_id) VALUES ($1,$2)', [
      u.id,
      r.id,
    ]);
    if (i === 1) admin = u.id;
    else if (i === 2) operador = u.id;
    else cliente = u.id;
  }
  const { NestFactory } = require('@nestjs/core');
  app = await NestFactory.create(require('../dist/app.module.js').AppModule, {
    logger: false,
  });
  require('../dist/setup-app.js').setupApp(app);
  await app.init();
  tls = require('node:https').createServer(
    {
      minVersion: 'TLSv1.3',
      cert: readFileSync('secrets/auth-tls.crt'),
      key: readFileSync('secrets/auth-tls.key'),
    },
    app.getHttpAdapter().getInstance(),
  );
  await new Promise((resolve) => tls.listen(0, '127.0.0.1', resolve));
});

after(async () => {
  if (tls?.listening) await new Promise((resolve) => tls.close(resolve));
  if (app) await app.close();
  if (ds?.isInitialized) await ds.destroy();
  if (created) {
    const c = new Client({ ...dbConfig, database: 'postgres' });
    await c.connect();
    try {
      await c.query(`DROP DATABASE "${database}" WITH (FORCE)`);
    } finally {
      await c.end();
    }
  }
});

run('01 restricciones SQL en user_db: rechaza email desechable y auditoría inmutable', async () => {
  await assert.rejects(
    ds.query(
      "INSERT INTO users (cedula,nombres,apellidos,fecha_nacimiento,username,email,telefono,password_hash) VALUES ('1799999991','A','B','1990-01-01','badmail','x@mailinator.com','0999999991','hash')",
    ),
    { code: '23514' },
  );
  const r = await api('get', '/health').expect(200);
  assert.equal(r.body.status, 'ok');
  await new Promise((res) => setTimeout(res, 150));
  await assert.rejects(ds.query('DELETE FROM auth_audit_events'), /inmutables/);
});

run('02 login RS256 para ADMIN, OPERADOR y CLIENTE', async () => {
  adminToken = (
    await api('post', '/auth/login')
      .send({ identifier: 'testadmin', password })
      .expect(200)
  ).body.accessToken;
  operadorToken = (
    await api('post', '/auth/login')
      .send({ identifier: 'testoperador', password })
      .expect(200)
  ).body.accessToken;
  clienteToken = (
    await api('post', '/auth/login')
      .send({ identifier: 'testcliente@secureshop.ec', password })
      .expect(200)
  ).body.accessToken;
});

run('03 OPERADOR y CLIENTE tienen prohibido acceder a ms-users', async () => {
  for (const token of [operadorToken, clienteToken])
    for (const path of ['/users', '/roles', '/user-roles/user/' + cliente])
      await api('get', path, token).expect(403);
});

run('04 múltiples roles N:M permitidos (CLIENTE+OPERADOR) pero bloqueada auto-asignación', async () => {
  const operadorRole = (
    await ds.query("SELECT id FROM roles WHERE name='OPERADOR'")
  )[0].id;
  role = (
    await api('post', '/roles', adminToken)
      .send({ rol: 'SOPORTE', description: 'Soporte técnico' })
      .expect(201)
  ).body;

  // Auto-asignación bloqueada (CWE-266 -> 403)
  await api('post', '/user-roles', adminToken)
    .send({ userId: admin, roleId: role.id })
    .expect(403);

  // Asignar OPERADOR a un usuario que ya es CLIENTE -> PERMITIDO (N:M real)
  const assign = (
    await api('post', '/user-roles', adminToken)
      .send({ userId: cliente, roleId: operadorRole })
      .expect(201)
  ).body;

  // Con CLIENTE+OPERADOR: puede aprobar orden ajena, pero NO su propia orden (SoD)
  const orderId = randomUUID();
  assert.equal(
    (
      await internal(
        clienteToken,
        'orders.approve',
        { resource_id: orderId, resource_owner_id: operador },
        orderServiceToken,
      ).expect(200)
    ).body.allowed,
    true,
  );
  const selfApp = await internal(
    clienteToken,
    'orders.approve',
    { resource_id: orderId, resource_owner_id: cliente },
    orderServiceToken,
  ).expect(200);
  assert.equal(selfApp.body.allowed, false);
  assert.equal(selfApp.body.reason, 'sod_self_approval_forbidden');

  await api('delete', '/user-roles/' + assign.id, adminToken).expect(204);
});

run('05 ADMIN bloqueado para crear pedidos y OPERADOR con CRUD completo de productos', async () => {
  const admOrd = await internal(
    adminToken,
    'orders.create',
    {},
    orderServiceToken,
  ).expect(200);
  assert.equal(admOrd.body.allowed, false);
  assert.equal(admOrd.body.reason, 'admin_cannot_create_orders');

  for (const act of ['products.create', 'products.update', 'products.delete', 'categories.write']) {
    assert.equal(
      (await internal(operadorToken, act, {}, productServiceToken).expect(200)).body.allowed,
      true,
    );
  }
});

run('06 CWE-613: cambio de contraseña invalida JWT previo y email falso bloqueado en DTO', async () => {
  await api('post', '/users', adminToken)
    .send({
      cedula: '1712345679',
      nombres: 'Correo',
      apellidos: 'Desechable',
      fechaNacimiento: '1993-04-18',
      username: 'falso1',
      email: 'falso@mailinator.com',
      telefono: '0987654329',
      password: 'ClaveDePruebaSegura2026!',
    })
    .expect(400);

  user = (
    await api('post', '/users', adminToken)
      .send({
        cedula: '1712345678',
        nombres: 'Pedro Andrés',
        apellidos: 'Salazar Torres',
        fechaNacimiento: '1993-04-18',
        username: 'psalazar',
        email: 'psalazar@secureshop.ec',
        telefono: '0987654321',
        password: 'ClaveDePruebaSegura2026!',
      })
      .expect(201)
  ).body;

  const tok = (
    await api('post', '/auth/login')
      .send({ identifier: 'psalazar', password: 'ClaveDePruebaSegura2026!' })
      .expect(200)
  ).body.accessToken;
  await api('get', '/auth/me', tok).expect(200);

  await api('patch', '/users/' + user.id, adminToken)
    .send({ password: 'NuevaClavePrueba2026!' })
    .expect(200);
  await api('get', '/auth/me', tok).expect(401);
});

run('07 seed SecureShop repetible con los 3 roles y usuario multi-rol cvega', async () => {
  await new Promise((resolve) => tls.close(resolve));
  await app.close();
  app = undefined;
  await ds.undoLastMigration();
  await ds.undoLastMigration();
  await ds.undoLastMigration();
  await ds.runMigrations();

  const { spawnSync } = require('node:child_process');
  for (let i = 0; i < 2; i++) {
    const r = spawnSync(process.execPath, ['dist/database/seed.js'], {
      env: { ...process.env, SEED_PASSWORD: password },
      encoding: 'utf8',
    });
    assert.equal(r.status, 0, r.stderr || 'Falló seed SecureShop');
  }
  assert.deepEqual(
    (await ds.query('SELECT name FROM roles ORDER BY name')).map((x) => x.name),
    ['ADMIN', 'CLIENTE', 'OPERADOR'],
  );
  const cvegaRoles = (
    await ds.query(
      `SELECT r.name FROM user_roles ur JOIN users u ON u.id=ur.user_id JOIN roles r ON r.id=ur.role_id WHERE u.username='cvega' ORDER BY r.name`,
    )
  ).map((x) => x.name);
  assert.deepEqual(cvegaRoles, ['CLIENTE', 'OPERADOR']);
});
