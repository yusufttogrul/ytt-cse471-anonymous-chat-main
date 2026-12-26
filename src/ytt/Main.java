package ytt;

import java.nio.file.Path;
import java.util.List;
import javax.swing.SwingUtilities;
import ytt.ui.MainWindow;

/** Usage: java ytt.Main [--gateway] [--gateways FILE] */
public final class Main {
    private Main() {}

    public static void main(String[] args) {
        List<String> options = List.of(args);
        boolean gateway = options.contains("--gateway");
        int file = options.indexOf("--gateways");
        Path list = Path.of(file >= 0 && file + 1 < args.length ? args[file + 1] : "gateways.txt");
        SwingUtilities.invokeLater(() -> new MainWindow(gateway, list).setVisible(true));
    }
}
