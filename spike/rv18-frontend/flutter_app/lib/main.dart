import 'dart:convert';
import 'dart:html' as html;

import 'package:flutter/material.dart';

void main() {
  runApp(const RV18SpikeApp());
}

class RV18SpikeApp extends StatelessWidget {
  const RV18SpikeApp({super.key});

  @override
  Widget build(BuildContext context) {
    return const MaterialApp(
      title: 'RV18 spike - Flutter Web candidate',
      home: DrillScreen(),
    );
  }
}

class DrillScreen extends StatefulWidget {
  const DrillScreen({super.key});

  @override
  State<DrillScreen> createState() => _DrillScreenState();
}

class _DrillScreenState extends State<DrillScreen> {
  Map<String, dynamic>? drill;
  Map<String, dynamic>? shared;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final drillReq = await html.HttpRequest.request('/api/drill.json');
    final sharedReq = await html.HttpRequest.request('/shared_content.json');
    setState(() {
      drill = jsonDecode(drillReq.responseText!) as Map<String, dynamic>;
      shared = jsonDecode(sharedReq.responseText!) as Map<String, dynamic>;
    });
  }

  @override
  Widget build(BuildContext context) {
    if (drill == null || shared == null) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    final cardData = drill!['card_data'] as Map<String, dynamic>;
    final card = cardData['card'] as Map<String, dynamic>;
    final columns = (card['columns'] as List).cast<String>();
    final rows = (card['rows'] as List).cast<List>();
    final sql = card['sql'] as String;
    final bodyText = shared!['body_text'] as String;
    final headersText = shared!['headers_text'] as String;
    final hostnameToken = shared!['hostname_token'] as String;

    return Scaffold(
      appBar: AppBar(
        title: const Text('RV18 spike: Flutter Web candidate'),
        actions: [
          TextButton(
            key: const Key('nav-state'),
            onPressed: () {},
            child: const Text('State card', style: TextStyle(color: Colors.white)),
          ),
          TextButton(
            key: const Key('nav-sql'),
            onPressed: () {},
            child: const Text('SQL', style: TextStyle(color: Colors.white)),
          ),
          TextButton(
            key: const Key('nav-body'),
            onPressed: () {},
            child: const Text('Capture body', style: TextStyle(color: Colors.white)),
          ),
          TextButton(
            key: const Key('nav-headers'),
            onPressed: () {},
            child: const Text('Capture headers', style: TextStyle(color: Colors.white)),
          ),
          IconButton(
            key: const Key('btn-reload'),
            icon: const Icon(Icons.refresh),
            onPressed: _load,
          ),
        ],
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            SelectableText(cardData['heading'] as String,
                style: const TextStyle(fontSize: 20, fontWeight: FontWeight.bold)),
            SelectableText(cardData['meaning'] as String),
            const SizedBox(height: 16),
            Table(
              border: TableBorder.all(),
              children: [
                TableRow(
                  children: columns
                      .map((c) => Padding(padding: const EdgeInsets.all(4), child: Text(c)))
                      .toList(),
                ),
                for (final row in rows)
                  TableRow(
                    children: row
                        .map((cell) => Padding(
                              padding: const EdgeInsets.all(4),
                              child: SelectableText(cell.toString()),
                            ))
                        .toList(),
                  ),
              ],
            ),
            const SizedBox(height: 16),
            const Text('Synthetic hostname token', style: TextStyle(fontWeight: FontWeight.bold)),
            SelectableText(hostnameToken, style: const TextStyle(fontFamily: 'monospace')),
            const SizedBox(height: 16),
            const Text('SQL behind the card above (real, from the RV14 API)',
                style: TextStyle(fontWeight: FontWeight.bold)),
            Container(
              padding: const EdgeInsets.all(8),
              decoration: BoxDecoration(border: Border.all(color: Colors.grey)),
              child: SelectableText(sql, style: const TextStyle(fontFamily: 'monospace')),
            ),
            const SizedBox(height: 16),
            const Text(
              'Synthetic long capture response body (real bodies are snippet-length '
              'by design; this stands in to stress-test find-in-page/selection over a '
              'long block)',
              style: TextStyle(fontWeight: FontWeight.bold),
            ),
            Container(
              padding: const EdgeInsets.all(8),
              decoration: BoxDecoration(border: Border.all(color: Colors.grey)),
              child: SelectableText(bodyText, style: const TextStyle(fontFamily: 'monospace')),
            ),
            const SizedBox(height: 16),
            const Text('Synthetic capture headers block',
                style: TextStyle(fontWeight: FontWeight.bold)),
            Container(
              padding: const EdgeInsets.all(8),
              decoration: BoxDecoration(border: Border.all(color: Colors.grey)),
              child: SelectableText(headersText, style: const TextStyle(fontFamily: 'monospace')),
            ),
          ],
        ),
      ),
    );
  }
}
