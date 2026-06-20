const express = require('express');
const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');
const os = require('os');

const app = express();
const PORT = 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const ENCRYPTOR = path.join(__dirname, '..', 'build', 'encryptor.exe');
const MSYS2_BIN = 'C:\\msys64\\ucrt64\\bin';

/* ---- system info endpoint ---- */
app.get('/api/info', (_req, res) => {
    const exists = fs.existsSync(ENCRYPTOR);
    res.json({
        cpus: os.cpus().length,
        platform: os.platform(),
        encryptor: ENCRYPTOR,
        ready: exists
    });
});

/* ---- run encryptor (SSE stream) ---- */
app.post('/api/run', (req, res) => {
    const { operation, input, output, password, threads, chunkSize, threadList, algorithm, compression, db } = req.body;

    if (!operation || !input || !password) {
        return res.status(400).json({ error: 'Missing required fields' });
    }

    if (!fs.existsSync(ENCRYPTOR)) {
        return res.status(500).json({ error: 'Encryptor binary not found. Build the project first.' });
    }

    if (operation !== 'compare' && !output) {
        return res.status(400).json({ error: 'Output path is required' });
    }

    /* build CLI arguments */
    let args = [];
    if (operation === 'encrypt' || operation === 'decrypt') {
        args.push(operation, input, output);
    } else if (operation === 'folder_encrypt') {
        args.push('folder', 'encrypt', input, output);
    } else if (operation === 'folder_decrypt') {
        args.push('folder', 'decrypt', input, output);
    } else if (operation === 'batch_encrypt') {
        args.push('batch', 'encrypt', input, output);
    } else if (operation === 'batch_decrypt') {
        args.push('batch', 'decrypt', input, output);
    } else if (operation === 'compare') {
        args.push('compare', input);
    } else {
        return res.status(400).json({ error: `Unsupported operation: ${operation}` });
    }

    if (threads) args.push('--threads', threads.toString());
    if (chunkSize && (operation === 'encrypt' || operation === 'folder_encrypt' || operation === 'batch_encrypt')) {
        args.push('--chunk-size', chunkSize.toString());
    }
    if (algorithm) args.push('--algorithm', algorithm);
    if (compression) args.push('--compression', compression);
    if (db) args.push('--db', db);

    args.push('--gui');

    /* Clone process.env and normalize PATH/Path casing to prevent duplicates on Windows */
    const env = {};
    let pathVal = '';
    for (const key of Object.keys(process.env)) {
        if (key.toUpperCase() === 'PATH') {
            pathVal = process.env[key];
        } else {
            env[key] = process.env[key];
        }
    }
    env.PATH = `${MSYS2_BIN};${pathVal}`;
    env.PFE_PASSWORD = password;

    /* SSE headers */
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    const send = (type, text) => {
        res.write(`data: ${JSON.stringify({ type, text })}\n\n`);
    };

    send('info', `$ encryptor ${args.join(' ')}`);

    console.log(`[API] Spawning encryptor: ${ENCRYPTOR} ${args.join(' ')}`);
    console.log(`[API] CWD: ${path.join(__dirname, '..')}`);

    let child;
    try {
        child = spawn(ENCRYPTOR, args, { env, cwd: path.join(__dirname, '..') });
    } catch (err) {
        console.error("[API] Spawn catch error:", err);
        send('error', `Failed to start: ${err.message}`);
        send('done', '1');
        return res.end();
    }

    child.stdout.on('data', (data) => {
        console.log(`[API] STDOUT: ${data.toString().trim()}`);
        send('stdout', data.toString());
    });
    child.stderr.on('data', (data) => {
        console.log(`[API] STDERR: ${data.toString().trim()}`);
        send('stderr', data.toString());
    });

    child.on('error', (err) => {
        console.error("[API] Child error event:", err);
        send('error', `Process error: ${err.message}`);
        send('done', '1');
        res.end();
    });

    child.on('close', (code, signal) => {
        console.log(`[API] Child close event with code: ${code}, signal: ${signal}`);
        send('done', String(code ?? 1));
        res.end();
    });

    /* kill the child if the browser disconnects */
    res.on('close', () => {
        if (!child.killed && !res.writableEnded) {
            console.log("[API] Client disconnected. Killing child process...");
            child.kill();
        }
    });
});

/* ---- history endpoint ---- */
app.get('/api/history', (req, res) => {
    if (!fs.existsSync(ENCRYPTOR)) {
        return res.status(500).json({ error: 'Encryptor binary not found. Build the project first.' });
    }

    const db = req.query.db || 'benchmarks.db';
    const args = ['history', '--db', db];

    const env = {};
    let pathVal = '';
    for (const key of Object.keys(process.env)) {
        if (key.toUpperCase() === 'PATH') {
            pathVal = process.env[key];
        } else {
            env[key] = process.env[key];
        }
    }
    env.PATH = `${MSYS2_BIN};${pathVal}`;

    const child = spawn(ENCRYPTOR, args, { env, cwd: path.join(__dirname, '..') });
    let stdout = '';
    let stderr = '';

    child.stdout.on('data', (data) => {
        stdout += data.toString();
    });

    child.stderr.on('data', (data) => {
        stderr += data.toString();
    });

    child.on('close', (code) => {
        if (code !== 0) {
            console.error(`[API] History command failed with code ${code}: ${stderr}`);
            return res.status(500).json({ error: `History command failed: ${stderr.trim()}` });
        }

        const lines = stdout.trim().split('\n');
        if (lines.length <= 1) {
            return res.json([]);
        }

        const headers = lines[0].split(',');
        const results = [];
        for (let i = 1; i < lines.length; i++) {
            const cols = lines[i].split(',');
            if (cols.length === headers.length) {
                const item = {};
                for (let j = 0; j < headers.length; j++) {
                    const val = cols[j];
                    if (headers[j] === 'file_size' || headers[j] === 'thread_count' || headers[j] === 'memory_usage') {
                        item[headers[j]] = parseInt(val) || 0;
                    } else if (headers[j] === 'encryption_time' || headers[j] === 'decryption_time' || headers[j] === 'throughput') {
                        item[headers[j]] = parseFloat(val) || 0.0;
                    } else {
                        item[headers[j]] = val;
                    }
                }
                results.push(item);
            }
        }
        res.json(results);
    });
});

/* ---- clear history endpoint ---- */
app.post('/api/history/clear', (req, res) => {
    const db = req.body.db || 'benchmarks.db';
    const dbPath = path.resolve(__dirname, '..', db);
    
    console.log(`[API] Clearing database history: ${dbPath}`);
    try {
        if (fs.existsSync(dbPath)) {
            fs.unlinkSync(dbPath);
            console.log('[API] Database file deleted successfully.');
        }
        res.json({ success: true, message: 'Database history cleared.' });
    } catch (err) {
        console.error('[API] Failed to delete database:', err);
        res.status(500).json({ error: `Failed to clear history: ${err.message}` });
    }
});

/* ---- file-info endpoint ---- */
app.get('/api/file-info', (req, res) => {
    const filePath = req.query.path;
    if (!filePath) {
        return res.status(400).json({ error: 'Path is required' });
    }
    try {
        const stats = fs.statSync(filePath);
        res.json({
            exists: true,
            size: stats.size,
            isDirectory: stats.isDirectory(),
            isFile: stats.isFile()
        });
    } catch (e) {
        res.json({ exists: false });
    }
});

/* ---- benchmark run endpoint (SSE stream) ---- */
app.post('/api/benchmark/run', (req, res) => {
    const { input, password, threadList, db } = req.body;

    if (!input || !password) {
        return res.status(400).json({ error: 'Missing required fields' });
    }

    if (!fs.existsSync(ENCRYPTOR)) {
        return res.status(500).json({ error: 'Encryptor binary not found. Build the project first.' });
    }

    const threads = (threadList || '1,2,4,8').split(',').map(s => parseInt(s.trim())).filter(n => !isNaN(n));
    const dbPath = db || 'benchmarks.db';

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    const send = (type, text) => {
        res.write(`data: ${JSON.stringify({ type, text })}\n\n`);
    };

    send('info', `Starting scalability benchmark sweep for threads: [${threads.join(', ')}]`);

    /* Clone process.env and normalize PATH/Path casing to prevent duplicates on Windows */
    const env = {};
    let pathVal = '';
    for (const key of Object.keys(process.env)) {
        if (key.toUpperCase() === 'PATH') {
            pathVal = process.env[key];
        } else {
            env[key] = process.env[key];
        }
    }
    env.PATH = `${MSYS2_BIN};${pathVal}`;
    env.PFE_PASSWORD = password;

    let index = 0;
    const results = [];

    const runNext = () => {
        if (index >= threads.length) {
            send('done', JSON.stringify(results));
            return res.end();
        }

        const t = threads[index];
        const args = ['compare', input, '--threads', t.toString(), '--db', dbPath, '--gui'];
        
        send('info', `$ encryptor compare ${input} --threads ${t} --db ${dbPath}`);
        console.log(`[API Benchmark] Spawning compare: ${ENCRYPTOR} ${args.join(' ')}`);

        const child = spawn(ENCRYPTOR, args, { env, cwd: path.join(__dirname, '..') });
        let stdout = '';
        let stderr = '';

        child.stdout.on('data', (data) => {
            stdout += data.toString();
        });
        child.stderr.on('data', (data) => {
            stderr += data.toString();
        });

        child.on('close', (code) => {
            if (code !== 0) {
                console.error(`[API Benchmark] Failed with code ${code}: ${stderr}`);
                send('error', `Benchmark run for thread count ${t} failed: ${stderr.trim()}`);
                return res.end();
            }

            // Parse stdout CSV
            const lines = stdout.trim().split('\n');
            const runInfo = { threads: t, data: {} };
            
            if (lines.length > 1) {
                const headers = lines[0].split(',');
                for (let i = 1; i < lines.length; i++) {
                    const cols = lines[i].split(',');
                    if (cols.length === headers.length) {
                        const alg = cols[0];
                        runInfo.data[alg] = {
                            time_enc: parseFloat(cols[1]),
                            time_dec: parseFloat(cols[2]),
                            throughput: parseFloat(cols[3]),
                            memory: parseInt(cols[4]) || 0
                        };
                    }
                }
            }

            results.push(runInfo);
            send('run_complete', JSON.stringify(runInfo));
            
            index++;
            setTimeout(runNext, 500);
        });
    };

    runNext();
});

/* ---- start ---- */
app.listen(PORT, () => {
    const ready = fs.existsSync(ENCRYPTOR);
    console.log('');
    console.log('  ╔══════════════════════════════════════╗');
    console.log('  ║          Parallel Encryptor          ║');
    console.log('  ╚══════════════════════════════════════╝');
    console.log(`  → http://localhost:${PORT}`);
    console.log(`  → Encryptor: ${ready ? '✔ found' : '✘ NOT FOUND — build the project first'}`);
    console.log('');
});
