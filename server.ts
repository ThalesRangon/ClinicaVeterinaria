import express, { Request, Response, NextFunction } from 'express';
import session from 'express-session';
import mysql, { RowDataPacket } from 'mysql2/promise';
import crypto from 'crypto';
import path from 'path';

const app = express();

declare module 'express-session' {
  interface SessionData {
    usuarioId: number;
    usuarioNome: string;
  }
}

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));

app.use(session({
  secret: 'clinica_vet_2026_secret',
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: { maxAge: 15 * 60 * 1000 }
}));

const pool = mysql.createPool({
  host: '127.0.0.1',
  user: 'saep_user',
  password: 'saep123',
  database: 'saep_db',
  waitForConnections: true,
  connectionLimit: 10
});

const CHAVE_LGPD = crypto.createHash('sha256').update('clinica_vet_2026').digest();

function criptografarCPF(cpf: string): string {
  const cipher = crypto.createCipheriv('aes-256-ecb', CHAVE_LGPD, null);
  return cipher.update(cpf, 'utf8', 'hex') + cipher.final('hex');
}

function descriptografarCPF(cpfSalvo: string): string {
  if (!cpfSalvo || cpfSalvo.startsWith('$2')) return '';
  try {
    const decipher = crypto.createDecipheriv('aes-256-ecb', CHAVE_LGPD, null);
    return decipher.update(cpfSalvo, 'hex', 'utf8') + decipher.final('utf8');
  } catch {
    return '';
  }
}

function mascararCPF(cpfSalvo: string): string {
  if (!cpfSalvo || cpfSalvo.startsWith('$2')) return '***.***.***-**';
  const limpo = descriptografarCPF(cpfSalvo).replace(/\D/g, '');
  if (limpo.length === 11) {
    return `***.${limpo.slice(3, 6)}.${limpo.slice(6, 9)}-**`;
  }
  return '***.***.***-**';
}

function dentroDoHorario(dataHora: string): boolean {
  const match = dataHora.match(/T(\d{2}):(\d{2})/);
  if (!match) return false;
  const mins = Number(match[1]) * 60 + Number(match[2]);
  return mins >= (7 * 60 + 30) && mins <= (19 * 60 + 30);
}

function formatarDataInput(valor: unknown): string {
  const dt = new Date(String(valor));
  if (Number.isNaN(dt.getTime())) return '';
  const p = (n: number) => String(n).padStart(2, '0');
  return `${dt.getFullYear()}-${p(dt.getMonth() + 1)}-${p(dt.getDate())}T${p(dt.getHours())}:${p(dt.getMinutes())}`;
}

function formatarDataBr(valor: unknown): string {
  const dt = new Date(String(valor));
  if (Number.isNaN(dt.getTime())) return '';
  const p = (n: number) => String(n).padStart(2, '0');
  return `${p(dt.getDate())}/${p(dt.getMonth() + 1)}/${dt.getFullYear()} às ${p(dt.getHours())}:${p(dt.getMinutes())}`;
}

function exigirLogin(req: Request, res: Response, next: NextFunction) {
  if (!req.session.usuarioId) {
    return res.redirect('/?erro=Sessao expirada. Faca login novamente.');
  }
  next();
}

// Tela de login e cadastro
app.get('/', (req: Request, res: Response) => {
  res.render('login', {
    erro: req.query.erro || '',
    sucesso: req.query.sucesso || '',
    modoCadastro: req.query.modo === 'cadastro'
  });
});

app.post('/login', async (req: Request, res: Response) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const senha = String(req.body.senha || '').trim();

    if (!email || !senha) {
      return res.render('login', {
        erro: 'Informe e-mail e senha.',
        sucesso: '',
        modoCadastro: false
      });
    }

    const [rows] = await pool.query<RowDataPacket[]>(
      'SELECT id, nome, senha FROM usuarios WHERE LOWER(email) = ?',
      [email]
    );
    const usuario = rows[0];

    if (!usuario || usuario.senha !== senha) {
      return res.render('login', {
        erro: 'E-mail ou senha inválidos.',
        sucesso: '',
        modoCadastro: false
      });
    }

    req.session.usuarioId = usuario.id;
    req.session.usuarioNome = usuario.nome;
    return res.redirect('/painel');
  } catch (err) {
    console.error('Erro no /login:', err);
    return res.render('login', {
      erro: 'Erro ao tentar entrar. Verifique o banco de dados.',
      sucesso: '',
      modoCadastro: false
    });
  }
});

app.post('/cadastro', async (req: Request, res: Response) => {
  try {
    const nome = String(req.body.nome || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const senha = String(req.body.senha || '').trim();

    if (!nome || !email || !senha) {
      return res.render('login', {
        erro: 'Preencha nome, e-mail e senha.',
        sucesso: '',
        modoCadastro: true
      });
    }

    const [existente] = await pool.query<RowDataPacket[]>(
      'SELECT id FROM usuarios WHERE LOWER(email) = ?',
      [email]
    );

    if (existente.length > 0) {
      return res.render('login', {
        erro: 'Já existe uma conta com esse e-mail.',
        sucesso: '',
        modoCadastro: true
      });
    }

    await pool.query(
      'INSERT INTO usuarios (nome, email, senha) VALUES (?, ?, ?)',
      [nome, email, senha]
    );

    return res.redirect('/?sucesso=Conta criada com sucesso. Faça seu login.');
  } catch (err) {
    console.error('Erro no /cadastro:', err);
    return res.render('login', {
      erro: 'Não foi possível criar a conta agora.',
      sucesso: '',
      modoCadastro: true
    });
  }
});

app.get('/logout', (req: Request, res: Response) => {
  req.session.destroy(() => res.redirect('/'));
});

// Painel principal
app.get('/painel', exigirLogin, (req: Request, res: Response) => {
  res.render('painel', { usuario: req.session.usuarioNome });
});

// Tutores
app.get('/tutores', exigirLogin, async (req: Request, res: Response) => {
  try {
    const busca = String(req.query.busca || '').trim();
    const editarId = Number(req.query.editar || 0);
    let tutorEdicao: Record<string, unknown> | null = null;

    if (editarId > 0) {
      const [editRows] = await pool.query<RowDataPacket[]>(
        'SELECT * FROM tutores WHERE id = ?',
        [editarId]
      );
      if (editRows[0]) {
        tutorEdicao = {
          ...editRows[0],
          cpf_campo: descriptografarCPF(editRows[0].cpf)
        };
      }
    }

    const [rows] = busca
      ? await pool.query<RowDataPacket[]>(
          'SELECT * FROM tutores WHERE nome LIKE ? OR telefone LIKE ? ORDER BY id DESC',
          [`%${busca}%`, `%${busca}%`]
        )
      : await pool.query<RowDataPacket[]>('SELECT * FROM tutores ORDER BY id DESC');

    const tutores = rows.map(t => ({
      ...t,
      cpf_mascarado: mascararCPF(t.cpf)
    }));

    return res.render('tutores', {
      usuario: req.session.usuarioNome,
      tutores,
      tutorEdicao,
      busca,
      msg: req.query.msg || ''
    });
  } catch (err) {
    console.error('Erro ao carregar /tutores:', err);
    return res.redirect('/painel');
  }
});

app.post('/tutores', exigirLogin, async (req: Request, res: Response) => {
  try {
    const id = Number(req.body.id || 0);
    const nome = String(req.body.nome || '').trim();
    const cpfDigitado = String(req.body.cpf || '').trim();
    const telefone = String(req.body.telefone || '').trim();

    if (!nome || !telefone) {
      return res.redirect('/tutores?msg=Preencha nome e telefone.');
    }

    if (id > 0) {
      const [atualRows] = await pool.query<RowDataPacket[]>(
        'SELECT cpf FROM tutores WHERE id = ?',
        [id]
      );
      if (!atualRows[0]) {
        return res.redirect('/tutores?msg=Tutor não encontrado.');
      }

      const cpfFinal = cpfDigitado
        ? criptografarCPF(cpfDigitado)
        : String(atualRows[0].cpf || '');

      await pool.query(
        'UPDATE tutores SET nome = ?, cpf = ?, telefone = ? WHERE id = ?',
        [nome, cpfFinal, telefone, id]
      );

      return res.redirect('/tutores?msg=Dados do tutor atualizados.');
    }

    if (!cpfDigitado) {
      return res.redirect('/tutores?msg=Informe o CPF para cadastrar.');
    }

    await pool.query(
      'INSERT INTO tutores (nome, cpf, telefone) VALUES (?, ?, ?)',
      [nome, criptografarCPF(cpfDigitado), telefone]
    );

    return res.redirect('/tutores?msg=Tutor cadastrado com sucesso.');
  } catch (err) {
    console.error('Erro ao salvar tutor:', err);
    return res.redirect('/tutores?msg=Erro ao salvar tutor.');
  }
});

// Pets
app.get('/pets', exigirLogin, async (req: Request, res: Response) => {
  try {
    const editarId = Number(req.query.editar || 0);

    const [tutores] = await pool.query<RowDataPacket[]>(
      'SELECT id, nome FROM tutores ORDER BY nome ASC'
    );
    const [pets] = await pool.query<RowDataPacket[]>(`
      SELECT p.*, t.nome AS tutor_nome
      FROM pets p
      INNER JOIN tutores t ON p.tutor_id = t.id
      ORDER BY p.id DESC
    `);

    let petEdicao: Record<string, unknown> | null = null;
    if (editarId > 0) {
      const [editRows] = await pool.query<RowDataPacket[]>(
        'SELECT * FROM pets WHERE id = ?',
        [editarId]
      );
      petEdicao = editRows[0] || null;
    }

    return res.render('pets', {
      usuario: req.session.usuarioNome,
      tutores,
      pets,
      petEdicao,
      msg: req.query.msg || ''
    });
  } catch (err) {
    console.error('Erro ao carregar /pets:', err);
    return res.redirect('/painel');
  }
});

app.post('/pets', exigirLogin, async (req: Request, res: Response) => {
  try {
    const id = Number(req.body.id || 0);
    const nome = String(req.body.nome || '').trim();
    const especie = String(req.body.especie || '').trim();
    const tutorId = Number(req.body.tutor_id || 0);

    if (!nome || !especie || tutorId <= 0) {
      return res.redirect('/pets?msg=Preencha nome, espécie e selecione o tutor.');
    }

    const [tutorRows] = await pool.query<RowDataPacket[]>(
      'SELECT id FROM tutores WHERE id = ?',
      [tutorId]
    );
    if (!tutorRows[0]) {
      return res.redirect('/pets?msg=Tutor selecionado não existe.');
    }

    if (id > 0) {
      await pool.query(
        'UPDATE pets SET nome = ?, especie = ?, tutor_id = ? WHERE id = ?',
        [nome, especie, tutorId, id]
      );
      return res.redirect('/pets?msg=Dados do pet atualizados.');
    }

    await pool.query(
      'INSERT INTO pets (nome, especie, tutor_id) VALUES (?, ?, ?)',
      [nome, especie, tutorId]
    );
    return res.redirect('/pets?msg=Pet cadastrado.');
  } catch (err) {
    console.error('Erro ao salvar pet:', err);
    return res.redirect('/pets?msg=Erro ao salvar pet.');
  }
});

// Agendamentos
app.get('/agendamentos', exigirLogin, async (req: Request, res: Response) => {
  try {
    const editarId = Number(req.query.editar || 0);

    const [pets] = await pool.query<RowDataPacket[]>(`
      SELECT p.id, p.nome AS pet_nome, p.especie, p.tutor_id, t.nome AS tutor_nome
      FROM pets p
      INNER JOIN tutores t ON p.tutor_id = t.id
      ORDER BY p.nome ASC
    `);

    const [rows] = await pool.query<RowDataPacket[]>(`
      SELECT
        a.id AS agendamento_id, a.data_agendamento,
        p.id AS pet_id, p.nome AS pet_nome, p.especie,
        t.id AS tutor_id, t.nome AS tutor_nome, t.cpf AS tutor_cpf, t.telefone AS tutor_telefone
      FROM agendamentos a
      INNER JOIN pets p ON a.pet_id = p.id
      INNER JOIN tutores t ON a.tutor_id = t.id
      ORDER BY a.data_agendamento ASC
    `);

    const agendamentos = rows.map(ag => ({
      ...ag,
      tutor_cpf_mascarado: mascararCPF(ag.tutor_cpf),
      dataInput: formatarDataInput(ag.data_agendamento),
      dataBr: formatarDataBr(ag.data_agendamento)
    }));

    const agendamentoEdicao = editarId > 0
      ? agendamentos.find((item: Record<string, unknown>) => Number(item.agendamento_id) === editarId) || null
      : null;

    return res.render('agendamentos', {
      usuario: req.session.usuarioNome,
      pets,
      agendamentos,
      agendamentoEdicao,
      msg: req.query.msg || ''
    });
  } catch (err) {
    console.error('Erro ao carregar /agendamentos:', err);
    return res.redirect('/painel');
  }
});

app.post('/agendamentos', exigirLogin, async (req: Request, res: Response) => {
  try {
    const id = Number(req.body.id || 0);
    const dataAgendamento = String(req.body.data_agendamento || '').trim();
    const petId = Number(req.body.pet_id || 0);

    if (!dentroDoHorario(dataAgendamento)) {
      return res.redirect('/agendamentos?msg=Horários permitidos apenas entre 07:30 e 19:30.');
    }

    const [petRows] = await pool.query<RowDataPacket[]>(
      'SELECT tutor_id FROM pets WHERE id = ?',
      [petId]
    );
    if (!petRows[0]) {
      return res.redirect('/agendamentos?msg=Selecione um pet válido.');
    }

    if (id > 0) {
      await pool.query(
        'UPDATE agendamentos SET data_agendamento = ?, pet_id = ?, tutor_id = ? WHERE id = ?',
        [dataAgendamento, petId, petRows[0].tutor_id, id]
      );
      return res.redirect('/agendamentos?msg=Agendamento atualizado.');
    }

    await pool.query(
      'INSERT INTO agendamentos (data_agendamento, tutor_id, pet_id) VALUES (?, ?, ?)',
      [dataAgendamento, petRows[0].tutor_id, petId]
    );
    return res.redirect('/agendamentos?msg=Agendamento registrado.');
  } catch (err) {
    console.error('Erro ao salvar agendamento:', err);
    return res.redirect('/agendamentos?msg=Erro ao salvar agendamento.');
  }
});

app.post('/agendamentos/atualizar', exigirLogin, async (req: Request, res: Response) => {
  try {
    const agendamentoId = Number(req.body.agendamento_id || 0);
    const novaData = String(req.body.nova_data || '').trim();

    if (agendamentoId <= 0) {
      return res.redirect('/agendamentos?msg=Agendamento inválido.');
    }

    if (!dentroDoHorario(novaData)) {
      return res.redirect('/agendamentos?msg=Horários permitidos apenas entre 07:30 e 19:30.');
    }

    await pool.query(
      'UPDATE agendamentos SET data_agendamento = ? WHERE id = ?',
      [novaData, agendamentoId]
    );
    return res.redirect('/agendamentos?msg=Horário atualizado.');
  } catch (err) {
    console.error('Erro ao atualizar horário:', err);
    return res.redirect('/agendamentos?msg=Erro ao atualizar horário.');
  }
});

// Fallback caso acessem rota inexistente
app.use((req: Request, res: Response) => {
  if (req.session.usuarioId) {
    return res.redirect('/painel');
  }
  return res.redirect('/');
});

app.listen(3000, () => console.log('Clínica rodando em http://localhost:3000'));