import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.io.*;
import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.List;
import java.util.regex.*;
import java.util.zip.*;

public class OsirisLauncher {
    // Tür: GH = GitHub son sürüm, WEB = sayfadaki bağlantıyı bul, URL = doğrudan, MANUAL = elle
    record Tool(String name, String desc, String page, String type, String source, String pattern) {}

    static Tool nir(String n, String d, String page, String file) {
        String p = "https://www.nirsoft.net/utils/" + page;
        return new Tool(n, d, p, "WEB", p, file + "(-x64)?\\.zip");
    }
    static Tool gh(String n, String d, String repo, String pattern) {
        return new Tool(n, d, "https://github.com/" + repo + "/releases", "GH", repo, pattern);
    }
    static Tool direct(String n, String d, String page, String url) {
        return new Tool(n, d, page, "URL", url, "");
    }
    static final String ANY = "\\.(exe|jar|zip)$";
    static final List<Tool> TOOLS = List.of(
        new Tool("Everything", "Anlık dosya arama (silinmiş/yeniden adlandırılmış hile dosyaları)", "https://www.voidtools.com/tr-tr/", "WEB", "https://www.voidtools.com/downloads/", "Everything-[0-9.]+\\.x64\\.zip"),
        gh("System Informer", "Süreç, modül, handle, bellek string taraması", "winsiderss/systeminformer", "bin\\.zip$|setup\\.exe$"),
        nir("FolderChangesView", "Klasörde anlık dosya değişikliği izleme", "folder_changes_view.html", "folderchangesview"),
        nir("Dll Detector (InjectedDLL)", "Süreçlere enjekte edilmiş DLL tespiti", "injected_dll.html", "injecteddll"),
        gh("USBDetector", "USB cihaz geçmişi", "Orbdiff/USBDetector", ANY),
        nir("WinPrefetchView", "Prefetch: çalıştırılan programlar", "win_prefetch_view.html", "winprefetchview"),
        direct("Timeline Explorer", "CSV/zaman çizelgesi analizi (Eric Zimmerman)", "https://ericzimmerman.github.io/", "https://f001.backblazeb2.com/file/EricZimmermanTools/TimelineExplorer.zip"),
        direct("Process Hacker 2.39", "Süreç/bellek/handle inceleme (kurulum dosyası)", "https://sourceforge.net/projects/processhacker/files/processhacker2/", "https://sourceforge.net/projects/processhacker/files/processhacker2/processhacker-2.39-setup.exe/download"),
        nir("Browser Downloads View", "Tarayıcı indirme geçmişi", "web_browser_downloads_view.html", "browserdownloadsview"),
        new Tool("NirSoft", "Tüm NirSoft araçları (web sitesi)", "https://www.nirsoft.net", "MANUAL", "", ""),
        new Tool("ShellBag Analyzer (PrivaZer)", "Klasör gezinme izleri (sadece analiz; TEMİZLEMEYİN)", "https://privazer.com/tr/download-shellbag-analyzer-shellbag-cleaner.php", "WEB", "https://privazer.com/tr/download-shellbag-analyzer-shellbag-cleaner.php", "shellbag[^\"']*\\.exe"),
        nir("LastActivityView", "Bilgisayardaki son etkinlikler", "computer_activity_view.html", "lastactivityview"),
        new Tool("JournalTool", "USN Journal inceleme (MediaFire: elle indirilir)", "https://www.mediafire.com/file/eo096fdy94vid55/journal-tool_(4).exe/file", "MANUAL", "", ""),
        gh("JournalTrace", "USN Journal iz sürme", "spokwn/JournalTrace", ANY),
        gh("Luyten", "Java decompiler (jar/mod inceleme)", "deathmarine/luyten", "\\.exe$|\\.jar$"),
        direct("Jarabel Light", "Jar/mod analizi", "https://github.com/nay-cat/Jarabel/releases", "https://github.com/nay-cat/Jarabel/releases/download/light/Jarabel.Light.exe"),
        direct("RedLotus ModAnalyzer", "Mod analizi", "https://github.com/ItzIceHere/RedLotus-ModAnalyzer/releases", "https://github.com/ItzIceHere/RedLotus-ModAnalyzer/releases/download/RL/RedLotusModAnalyzer.exe"),
        direct("RedLotus TaskSentinel", "Görev/süreç gözetleme", "https://github.com/ItzIceHere/RedLotus-Task-Sentinel/releases", "https://github.com/ItzIceHere/RedLotus-Task-Sentinel/releases/download/RL/RedLotusTaskSentinel.exe"),
        gh("JARParser", "Jar çalıştırma/iz analizi", "Orbdiff/JARParser", ANY),
        direct("InjGen", "Injection tespiti", "https://github.com/NotRequiem/InjGen/releases", "https://github.com/NotRequiem/InjGen/releases/download/v2.0/InjGen.exe"),
        gh("PFTrace", "Prefetch iz analizi", "Orbdiff/PFTrace", ANY));

    static final HttpClient HTTP = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build();
    static Path toolsDir;
    static DefaultTableModel model;
    static JTable table;
    static JTextArea console;
    static JProgressBar bar = new JProgressBar();
    static JCheckBox admin = new JCheckBox("Yönetici olarak çalıştır", true);
    static final Set<Integer> busy = Collections.synchronizedSet(new HashSet<>());

    static void log(String s) { SwingUtilities.invokeLater(() -> { console.append(s + "\n"); console.setCaretPosition(console.getDocument().getLength()); }); }
    static Path dir(Tool t) { return toolsDir.resolve(t.name().replaceAll("[^A-Za-z0-9._ -]", "")); }

    static Path find(Tool t) {
        try (var s = Files.walk(dir(t), 4)) {
            return s.filter(Files::isRegularFile)
                .filter(p -> p.toString().toLowerCase().matches(".*\\.(exe|jar)$"))
                .min(Comparator.comparingInt((Path p) -> p.toString().endsWith(".exe") ? 0 : 1)
                    .thenComparingInt(p -> p.toString().contains("x86") || p.toString().contains("i386") ? 1 : 0)
                    .thenComparingInt(p -> p.getNameCount())
                    .thenComparingLong(p -> -p.toFile().length()))
                .orElse(null);
        } catch (IOException e) { return null; }
    }
    static void status(int i, String s) { SwingUtilities.invokeLater(() -> model.setValueAt(s, i, 2)); }
    static void refresh() { for (int i = 0; i < TOOLS.size(); i++) if (!busy.contains(i)) status(i, find(TOOLS.get(i)) != null ? "Hazır" : "İndirilmedi"); }

    static <T> T get(String url, HttpResponse.BodyHandler<T> h) throws Exception {
        String agent = url.contains("sourceforge") ? "Wget/1.21" : "Mozilla/5.0 OsirisLauncher";
        var r = HTTP.send(HttpRequest.newBuilder(URI.create(url)).header("User-Agent", agent).header("Referer", url).build(), h);
        if (r.statusCode() != 200) throw new IOException("HTTP " + r.statusCode() + " - " + url);
        return r.body();
    }

    static String resolve(Tool t) throws Exception {
        if (t.type().equals("URL")) return t.source();
        boolean isGh = t.type().equals("GH");
        String body = get(isGh ? "https://api.github.com/repos/" + t.source() + "/releases?per_page=5" : t.source(), HttpResponse.BodyHandlers.ofString());
        Matcher m = Pattern.compile(isGh ? "\"browser_download_url\"\\s*:\\s*\"([^\"]+)\"" : "href=[\"']([^\"']+)[\"']", Pattern.CASE_INSENSITIVE).matcher(body);
        Pattern want = Pattern.compile(t.pattern(), Pattern.CASE_INSENSITIVE);
        String found = null;
        while (m.find()) {
            String link = m.group(1);
            if (!want.matcher(link).find()) continue;
            if (!isGh) link = URI.create(t.source()).resolve(link.replace(" ", "%20")).toString();
            if (isGh) return link;
            if (found == null || link.contains("x64")) found = link;
        }
        if (found == null) throw new IOException("İndirme bağlantısı bulunamadı");
        return found;
    }

    static void download(int i) {
        Tool t = TOOLS.get(i);
        if (t.type().equals("MANUAL")) { log(t.name() + ": 'Sayfayı Aç' ile indirin, sonra 'Dosya Ekle'ye basın."); return; }
        if (!busy.add(i)) return;
        status(i, "İndiriliyor...");
        try {
            String url = resolve(t);
            String name = url.replaceAll("/download$", "").replaceAll("\\?.*", "");
            name = name.substring(name.lastIndexOf('/') + 1).replaceAll("[^A-Za-z0-9._()-]", "_");
            Files.createDirectories(dir(t));
            Path part = dir(t).resolve(name + ".part");
            get(url, HttpResponse.BodyHandlers.ofFile(part));
            byte[] head;
            try (var in = Files.newInputStream(part)) { head = in.readNBytes(2); }
            String magic = new String(head);
            if (!magic.equals("MZ") && !magic.equals("PK")) { Files.delete(part); throw new IOException("Gelen dosya program/zip değil"); }
            Path file = Files.move(part, dir(t).resolve(name), StandardCopyOption.REPLACE_EXISTING);
            log(t.name() + " indirildi. SHA-256: " + sha(file));
            if (name.toLowerCase().endsWith(".zip")) unzip(file, dir(t));
        } catch (Exception e) {
            log("HATA " + t.name() + ": " + e.getMessage() + " (Sayfayı Aç + Dosya Ekle kullanın)");
        } finally { busy.remove(i); SwingUtilities.invokeLater(OsirisLauncher::refresh); }
    }

    static String sha(Path p) throws Exception {
        var md = MessageDigest.getInstance("SHA-256");
        try (var in = Files.newInputStream(p)) { byte[] b = new byte[65536]; for (int n; (n = in.read(b)) > 0;) md.update(b, 0, n); }
        return String.format("%064x", new java.math.BigInteger(1, md.digest()));
    }

    static void unzip(Path zip, Path to) throws IOException {
        try (var z = new ZipInputStream(Files.newInputStream(zip))) {
            for (ZipEntry e; (e = z.getNextEntry()) != null;) {
                Path out = to.resolve(e.getName()).normalize();
                if (!out.startsWith(to)) continue;
                if (e.isDirectory()) Files.createDirectories(out);
                else { Files.createDirectories(out.getParent()); Files.copy(z, out, StandardCopyOption.REPLACE_EXISTING); }
            }
        }
    }

    static void exec(String... cmd) {
        try { new ProcessBuilder(cmd).start(); } catch (IOException e) { log("HATA: " + e.getMessage()); }
    }
    static String q(Object o) { return "'" + o.toString().replace("'", "''") + "'"; }

    static void run(int i) {
        Path f = find(TOOLS.get(i));
        if (f == null) { log("Önce indirin veya dosya ekleyin: " + TOOLS.get(i).name()); return; }
        boolean jar = f.toString().toLowerCase().endsWith(".jar");
        String cmd = "Start-Process -FilePath " + q(jar ? "javaw" : f) + " -WorkingDirectory " + q(f.getParent())
            + (jar ? " -ArgumentList " + q("-jar \"" + f + "\"") : "") + (admin.isSelected() ? " -Verb RunAs" : "");
        exec("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", cmd);
        log("Çalıştırılıyor: " + f);
    }

    static void web(String url) {
        try { Desktop.getDesktop().browse(URI.create(url)); } catch (Exception e) { log("Sayfa açılamadı: " + url); }
    }

    static void openFolder(String path) {
        if (path.startsWith("shell:")) { exec("explorer.exe", path); return; }
        Matcher m = Pattern.compile("%([^%]+)%").matcher(path);
        String real = m.replaceAll(r -> Matcher.quoteReplacement(Objects.toString(System.getenv(r.group(1)), r.group())));
        if (!new File(real).isDirectory()) { log("Klasör bulunamadı (veya erişim yok): " + real); return; }
        exec("explorer.exe", real);
        log("Açıldı: " + real);
    }

    static JButton button(String text, Runnable action) {
        var b = new JButton(text);
        b.addActionListener(e -> action.run());
        return b;
    }
    static void selected(java.util.function.IntConsumer c) {
        int i = table.getSelectedRow();
        if (i < 0) log("Listeden bir araç seçin."); else c.accept(i);
    }
    static void addFile(int i) {
        var fc = new JFileChooser(System.getProperty("user.home") + "/Downloads");
        if (fc.showOpenDialog(table) != JFileChooser.APPROVE_OPTION) return;
        try {
            Path src = fc.getSelectedFile().toPath(), d = dir(TOOLS.get(i));
            Files.createDirectories(d);
            Path out = Files.copy(src, d.resolve(src.getFileName()), StandardCopyOption.REPLACE_EXISTING);
            if (out.toString().toLowerCase().endsWith(".zip")) unzip(out, d);
            log("Eklendi: " + out);
            refresh();
        } catch (IOException e) { log("HATA: " + e.getMessage()); }
    }

    static final String[][] FOLDERS = {
        {"Minecraft (.minecraft)", "%APPDATA%\\.minecraft"}, {"mods", "%APPDATA%\\.minecraft\\mods"},
        {"versions", "%APPDATA%\\.minecraft\\versions"}, {"resourcepacks", "%APPDATA%\\.minecraft\\resourcepacks"},
        {"shaderpacks", "%APPDATA%\\.minecraft\\shaderpacks"}, {"logs", "%APPDATA%\\.minecraft\\logs"},
        {"screenshots", "%APPDATA%\\.minecraft\\screenshots"}, {"saves", "%APPDATA%\\.minecraft\\saves"},
        {"AppData\\Roaming", "%APPDATA%"}, {"AppData\\Local", "%LOCALAPPDATA%"},
        {"AppData\\LocalLow", "%USERPROFILE%\\AppData\\LocalLow"}, {"ProgramData", "%ProgramData%"},
        {"Temp (kullanıcı)", "%TEMP%"}, {"Windows\\Temp", "shell:Windows\\Temp"},
        {"Prefetch", "shell:Windows\\Prefetch"}, {"Recent", "shell:Recent"},
        {"Startup (kullanıcı)", "shell:Startup"}, {"Startup (tüm kullanıcılar)", "shell:Common Startup"},
        {"Downloads", "shell:Downloads"}, {"Desktop", "shell:Desktop"},
        {"Geri Dönüşüm Kutusu", "shell:RecycleBinFolder"}, {"Program Files", "%ProgramFiles%"},
        {"Program Files (x86)", "%ProgramFiles(x86)%"}};

    static void ui() {
        var frame = new JFrame("Osiris CheatCheck Launcher - Minecraft Hile Kontrol Araçları");
        model = new DefaultTableModel(new String[]{"Araç", "Açıklama", "Durum"}, 0) {
            public boolean isCellEditable(int r, int c) { return false; }
        };
        for (Tool t : TOOLS) model.addRow(new Object[]{t.name(), t.desc(), "İndirilmedi"});
        table = new JTable(model);
        table.setRowHeight(24);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        int[] w = {200, 380, 100};
        for (int i = 0; i < 3; i++) table.getColumnModel().getColumn(i).setPreferredWidth(w[i]);
        table.addMouseListener(new java.awt.event.MouseAdapter() {
            public void mouseClicked(java.awt.event.MouseEvent e) { if (e.getClickCount() == 2) selected(OsirisLauncher::run); }
        });

        var title = new JLabel("Hile Kontrol Araçları");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 18f));
        var topRight = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        topRight.add(button("Tools klasörünü aç", () -> openFolder(toolsDir.toString())));
        topRight.add(button("Hepsini İndir", () -> new Thread(() -> {
            bar.setIndeterminate(true);
            for (int i = 0; i < TOOLS.size(); i++) if (find(TOOLS.get(i)) == null) download(i);
            SwingUtilities.invokeLater(() -> bar.setIndeterminate(false));
            log("Toplu indirme bitti.");
        }).start()));
        topRight.add(admin);
        var top = new JPanel(new BorderLayout());
        top.add(title, BorderLayout.WEST);
        top.add(topRight, BorderLayout.EAST);

        var actions = new JPanel(new FlowLayout(FlowLayout.LEFT));
        actions.add(button("▶ Çalıştır", () -> selected(OsirisLauncher::run)));
        actions.add(button("⬇ İndir", () -> selected(i -> new Thread(() -> download(i)).start())));
        actions.add(button("Sayfayı Aç", () -> selected(i -> web(TOOLS.get(i).page()))));
        actions.add(button("Araç Klasörü", () -> selected(i -> {
            try { openFolder(Files.createDirectories(dir(TOOLS.get(i))).toString()); } catch (IOException e) { log(e.getMessage()); }
        })));
        actions.add(button("Dosya Ekle (elle indirilen)", () -> selected(OsirisLauncher::addFile)));
        var left = new JPanel(new BorderLayout());
        left.add(new JScrollPane(table));
        left.add(actions, BorderLayout.SOUTH);

        var grid = new JPanel(new GridLayout(0, 2, 6, 6));
        for (String[] f : FOLDERS) grid.add(button(f[0], () -> openFolder(f[1])));
        var right = new JPanel(new BorderLayout());
        right.setBorder(BorderFactory.createTitledBorder("Klasör Kısayolları"));
        right.add(grid, BorderLayout.NORTH);

        var split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, right);
        split.setResizeWeight(1);
        console = new JTextArea(8, 80);
        console.setEditable(false);
        console.setBackground(new Color(18, 18, 18));
        console.setForeground(new Color(220, 220, 220));
        console.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        var bottom = new JPanel(new BorderLayout(0, 4));
        bottom.add(bar, BorderLayout.NORTH);
        bottom.add(new JScrollPane(console));
        frame.add(top, BorderLayout.NORTH);
        frame.add(split);
        frame.add(bottom, BorderLayout.SOUTH);
        frame.setSize(1140, 720);
        frame.setLocationRelativeTo(null);
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setVisible(true);
        log("Hazır. Tools klasörü: " + toolsDir);
        refresh();
    }

    public static void main(String[] args) throws Exception {
        Path self = Paths.get(OsirisLauncher.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        toolsDir = (Files.isRegularFile(self) ? self.getParent() : Paths.get("")).toAbsolutePath().resolve("Tools");
        try { Files.createDirectories(toolsDir); }
        catch (IOException e) { toolsDir = Files.createDirectories(Paths.get(System.getProperty("user.home"), "OsirisTools")); }
        UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        SwingUtilities.invokeLater(OsirisLauncher::ui);
    }
}
