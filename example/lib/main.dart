import 'dart:convert';

import 'package:dartssh2/dartssh2.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:wheex_chip_key/wheex_chip_key.dart';

/// Step 1 test: make a key in the phone's chip, put it on a server,
/// then log in with it and run `whoami`.
void main() => runApp(const MaterialApp(home: TestScreen()));

const _alias = 'test';
const _chip = WheexChipKey();

class TestScreen extends StatefulWidget {
  const TestScreen({super.key});

  @override
  State<TestScreen> createState() => _TestScreenState();
}

class _TestScreenState extends State<TestScreen> {
  final _host = TextEditingController();
  final _port = TextEditingController(text: '22');
  final _user = TextEditingController();
  final _log = <String>[];
  String? _keyLine;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    _load();
  }

  void _say(String s) => setState(() => _log.add(s));

  Future<void> _load() async {
    final ok = await _chip.isAvailable();
    _say('Chip available: $ok');
    final pub = await _chip.publicKey(_alias);
    if (pub != null) setState(() => _keyLine = WheexChipKey.authorizedKeysLine(pub));
  }

  Future<void> _run(String label, Future<void> Function() f) async {
    setState(() => _busy = true);
    final sw = Stopwatch()..start();
    try {
      await f();
      _say('$label: done in ${sw.elapsedMilliseconds} ms');
    } catch (e) {
      _say('$label failed: $e');
    } finally {
      setState(() => _busy = false);
    }
  }

  Future<void> _createKey() => _run('Create key', () async {
        final pub = await _chip.createKey(_alias);
        setState(() => _keyLine = WheexChipKey.authorizedKeysLine(pub));
      });

  Future<void> _connect() => _run('Connect', () async {
        final pub = await _chip.publicKey(_alias);
        if (pub == null) throw 'Create a key first';

        final identity = SSHIdentity.custom(
          type: WheexChipKey.sshKeyType,
          publicKey: SSHRawHostKey(WheexChipKey.sshPublicKeyBlob(pub)),
          signer: (data) async {
            _say('Server asked for a signature, waiting for Face ID / fingerprint…');
            final der = await _chip.sign(_alias, data, reason: 'Sign in to ${_host.text}');
            return SSHRawSignature(WheexChipKey.sshSignatureBlob(der));
          },
        );

        final socket = await SSHSocket.connect(_host.text.trim(), int.parse(_port.text.trim()));
        final client = SSHClient(
          socket,
          username: _user.text.trim(),
          identities: [identity],
          onVerifyHostKey: (type, fingerprint) {
            // Test app only: show it and accept. The real app asks the user.
            final hex = fingerprint.map((b) => b.toRadixString(16).padLeft(2, '0')).join(':');
            _say('Host key $type $hex');
            return true;
          },
        );
        await client.authenticated;
        _say('Logged in with the chip key');
        final out = await client.run('whoami');
        _say('whoami → ${utf8.decode(out).trim()}');
        client.close();
      });

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Chip key test')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          FilledButton(
            onPressed: _busy ? null : _createKey,
            child: Text(_keyLine == null ? 'Create key' : 'Make a new key'),
          ),
          if (_keyLine != null) ...[
            const SizedBox(height: 12),
            const Text('Add this line to ~/.ssh/authorized_keys on the server:'),
            SelectableText(_keyLine!, style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
            TextButton(
              onPressed: () {
                Clipboard.setData(ClipboardData(text: _keyLine!));
                _say('Copied the key line');
              },
              child: const Text('Copy'),
            ),
          ],
          const Divider(height: 32),
          TextField(controller: _host, decoration: const InputDecoration(labelText: 'Host')),
          TextField(controller: _port, decoration: const InputDecoration(labelText: 'Port'), keyboardType: TextInputType.number),
          TextField(controller: _user, decoration: const InputDecoration(labelText: 'Username'), autocorrect: false),
          const SizedBox(height: 12),
          FilledButton(onPressed: _busy ? null : _connect, child: const Text('Connect and run whoami')),
          const Divider(height: 32),
          for (final line in _log) Text(line, style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
        ],
      ),
    );
  }
}
