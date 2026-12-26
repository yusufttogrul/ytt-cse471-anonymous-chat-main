package ytt.ui;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.GridLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.swing.BorderFactory;
import javax.swing.ButtonGroup;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JMenu;
import javax.swing.JMenuBar;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JRadioButtonMenuItem;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import ytt.Developer;
import ytt.chat.ChatListener;
import ytt.chat.ChatSession;
import ytt.chat.Peer;
import ytt.crypto.Hello;
import ytt.crypto.Identity;
import ytt.net.GatewayList;
import ytt.net.Ipv4;
import ytt.net.Overlay;
import ytt.net.RawSegment;

/** The application window. All fields are used only on the Swing thread. */
public final class MainWindow extends JFrame {
    private final Path gatewayFile;

    private final JMenuItem generateKeys = new JMenuItem("Generate Keys");
    private final JMenuItem connect = new JMenuItem("Connect to network");
    private final JMenuItem disconnect = new JMenuItem("Disconnect from network");
    private final JRadioButtonMenuItem clientMode = new JRadioButtonMenuItem("Client");
    private final JRadioButtonMenuItem gatewayMode = new JRadioButtonMenuItem("Gateway");
    private final JMenuItem gatewayList = new JMenuItem("Gateway IP list...");

    private final JTabbedPane tabs = new JTabbedPane();
    private final ChatPane everyone = new ChatPane();
    /** Private conversations by peer id. */
    private final Map<String, PrivateTab> privateTabs = new HashMap<>();
    private final DefaultListModel<Object> onlineModel = new DefaultListModel<>();
    private final JList<Object> online = new JList<>(onlineModel);
    private final JTextField input = new JTextField();
    private final JButton send = new JButton("Send");
    private final JButton sendFile = new JButton("Send file...");
    private final JLabel status = new JLabel();

    private Identity identity;
    private String nickname;
    private volatile ChatSession session;       // also read by the shutdown hook
    private boolean busy;

    public MainWindow(boolean gateway, Path gatewayFile) {
        super("Anonymous Encrypted Chat");
        this.gatewayFile = gatewayFile;
        (gateway ? gatewayMode : clientMode).setSelected(true);
        setJMenuBar(menuBar());
        layoutComponents();
        connectActions();
        everyone.notice("Welcome. Use Menu > Generate Keys, then Menu > Connect to network.");
        refresh();
        new Timer(500, e -> refreshStatus()).start();
        // Ctrl-C and "docker stop" should send the quit message too.
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            ChatSession current = session;
            if (current != null) current.quit();
        }));
    }

    private JMenuBar menuBar() {
        JMenu menu = new JMenu("Menu");
        menu.add(generateKeys);
        menu.add(connect);
        menu.add(disconnect);
        menu.addSeparator();
        JMenu mode = new JMenu("Mode");
        ButtonGroup modes = new ButtonGroup();
        modes.add(clientMode);
        modes.add(gatewayMode);
        mode.add(clientMode);
        mode.add(gatewayMode);
        menu.add(mode);
        menu.add(gatewayList);
        menu.addSeparator();
        JMenuItem exit = new JMenuItem("Exit");
        exit.addActionListener(e -> exit());
        menu.add(exit);

        JMenu help = new JMenu("Help");
        JMenuItem about = new JMenuItem("About the developer");
        about.addActionListener(e -> JOptionPane.showMessageDialog(this,
                "Anonymous Encrypted Chat\nCSE471 Term Project, Fall 2026, Yeditepe University\n\n"
                        + "Developer: " + Developer.NAME + "\nStudent number: " + Developer.STUDENT_NUMBER,
                "About", JOptionPane.INFORMATION_MESSAGE));
        help.add(about);

        JMenuBar bar = new JMenuBar();
        bar.add(menu);
        bar.add(help);
        return bar;
    }

    private void layoutComponents() {
        tabs.addTab("Everyone", new JScrollPane(everyone));
        JPanel side = new JPanel(new BorderLayout(4, 4));
        side.setBorder(BorderFactory.createTitledBorder("Online Users"));
        side.add(new JScrollPane(online));
        side.add(new JLabel("Double-click: private chat"), BorderLayout.SOUTH);
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, tabs, side);
        split.setResizeWeight(0.75);

        JPanel buttons = new JPanel(new GridLayout(1, 2, 4, 0));
        buttons.add(send);
        buttons.add(sendFile);
        JPanel bottom = new JPanel(new BorderLayout(6, 6));
        bottom.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));
        bottom.add(new JLabel("Enter a message:"), BorderLayout.WEST);
        bottom.add(input);
        bottom.add(buttons, BorderLayout.EAST);
        bottom.add(status, BorderLayout.SOUTH);

        add(split);
        add(bottom, BorderLayout.SOUTH);
        setPreferredSize(new Dimension(880, 560));
        pack();
        setLocationRelativeTo(null);
        split.setDividerLocation(620);
    }

    private void connectActions() {
        generateKeys.addActionListener(e -> generateKeys());
        connect.addActionListener(e -> connect());
        disconnect.addActionListener(e -> disconnect(() -> {}));
        clientMode.addActionListener(e -> refresh());
        gatewayMode.addActionListener(e -> refresh());
        gatewayList.addActionListener(e -> editGatewayList());
        send.addActionListener(e -> sendText());
        input.addActionListener(e -> sendText());
        sendFile.addActionListener(e -> sendFile());
        tabs.addChangeListener(e -> {
            PrivateTab tab = currentPrivateTab();
            if (tab != null) {
                tab.markRead();
                showTitle(tab);
            }
            refresh();
        });
        online.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && online.getSelectedValue() instanceof Peer peer) {
                    tabs.setSelectedComponent(tabFor(peer));
                    input.requestFocusInWindow();
                }
            }
        });
        setDefaultCloseOperation(DO_NOTHING_ON_CLOSE);
        addWindowListener(new WindowAdapter() {
            @Override public void windowClosing(WindowEvent e) {
                exit();
            }
        });
    }

    // ---- menu actions ----

    private void generateKeys() {
        try {
            identity = Identity.generate();
            everyone.notice("New RSA-" + Identity.KEY_BITS + " key pair created. Fingerprint: "
                    + Identity.fingerprint(identity.publicKey()));
        } catch (GeneralSecurityException e) {
            error(e.getMessage());
        }
        refresh();
    }

    private void connect() {
        try {
            List<Ipv4.Card> cards = Ipv4.cards();
            if (cards.isEmpty()) {
                error("No network card with an IPv4 address was found.");
                return;
            }
            Set<Integer> gateways = gatewayMode.isSelected() ? GatewayList.load(gatewayFile) : Set.of();
            JTextField name = new JTextField(nickname, 18);
            JComboBox<Ipv4.Card> card = new JComboBox<>(cards.toArray(Ipv4.Card[]::new));
            // The card that has no gateway behind it is most likely the chat subnet.
            cards.stream().filter(c -> gateways.stream().noneMatch(c::reaches)).findFirst()
                    .ifPresent(card::setSelectedItem);
            Object[] form = {"Nickname:", name, "Local subnet:", card};
            if (!askWithFocus("Connect to network", form, name)) return;
            String chosen = Hello.cleanNickname(name.getText());
            if (chosen.isEmpty()) {
                error("Please enter a nickname.");
                return;
            }
            nickname = chosen;
            open((Ipv4.Card) card.getSelectedItem(), gateways, cards);
        } catch (IOException | IllegalArgumentException e) {
            error(e.getMessage());
        } catch (LinkageError e) {
            error("The native library could not be loaded. It needs Linux: see README.md.\n" + e.getMessage());
        }
    }

    /** An OK/Cancel dialog that starts with the cursor in {@code field} instead of on OK. */
    private boolean askWithFocus(String title, Object[] form, JTextField field) {
        JOptionPane pane = new JOptionPane(form, JOptionPane.PLAIN_MESSAGE, JOptionPane.OK_CANCEL_OPTION) {
            @Override public void selectInitialValue() {
                super.selectInitialValue();     // makes OK the button that Enter presses
                field.requestFocusInWindow();
            }
        };
        JDialog dialog = pane.createDialog(this, title);
        dialog.setVisible(true);
        dialog.dispose();
        return Integer.valueOf(JOptionPane.OK_OPTION).equals(pane.getValue());
    }

    private void open(Ipv4.Card subnet, Set<Integer> gateways, List<Ipv4.Card> cards) throws IOException {
        List<RawSegment> uplinks = new ArrayList<>();
        RawSegment local = RawSegment.subnet(subnet);
        try {
            for (var link : GatewayList.neighbours(gateways, cards).entrySet()) {
                uplinks.add(RawSegment.uplink(link.getKey(), link.getValue()));
                link.getValue().forEach(ip -> everyone.notice(
                        "Gateway link: " + link.getKey().name() + " -> " + Ipv4.format(ip)));
            }
        } catch (IOException e) {
            local.close();
            uplinks.forEach(RawSegment::close);
            throw e;
        }
        if (gatewayMode.isSelected() && uplinks.isEmpty()) {
            everyone.notice("Warning: no gateway in " + gatewayFile + " can be reached directly.");
        }
        session = new ChatSession(identity, nickname, new Overlay(local, uplinks), new Events());
        session.start();
        everyone.notice("Connected as " + nickname + ".");
        showOnline(List.of());
        refresh();
        input.requestFocusInWindow();
    }

    /** The quit message takes a moment, so it is sent in the background. */
    private void disconnect(Runnable afterwards) {
        ChatSession old = session;
        if (old == null || busy) return;
        busy = true;
        refresh();
        new Thread(() -> {
            old.quit();
            SwingUtilities.invokeLater(() -> {
                session = null;
                busy = false;
                onlineModel.clear();
                everyone.notice("Disconnected.");
                privateTabs.values().forEach(PrivateTab::hideProgress);
                refresh();
                afterwards.run();
            });
        }, "disconnect").start();
    }

    private void exit() {
        if (session == null) System.exit(0);
        disconnect(() -> System.exit(0));
    }

    private void editGatewayList() {
        try {
            JTextArea text = new JTextArea(Files.exists(gatewayFile) ? Files.readString(gatewayFile) : "", 12, 34);
            Object[] form = {"One IP address per line. Used at the next connect.", new JScrollPane(text)};
            if (JOptionPane.showConfirmDialog(this, form, "Gateway IP list",
                    JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION) return;
            GatewayList.parse(text.getText());      // refuse to save a list with a mistake
            Files.writeString(gatewayFile, text.getText());
        } catch (IOException | IllegalArgumentException e) {
            error(e.getMessage());
        }
    }

    // ---- sending ----

    /** The private tab in front, or null when "Everyone" is. */
    private PrivateTab currentPrivateTab() {
        return tabs.getSelectedComponent() instanceof PrivateTab tab ? tab : null;
    }

    private boolean isOnline(PrivateTab tab) {
        return onlineModel.contains(tab.peer());
    }

    private void sendText() {
        String text = input.getText();
        if (session == null || busy || text.isBlank()) return;
        if (text.length() > ChatSession.MAX_TEXT) {
            error("The message is too long. Send it as a file instead.");
            return;
        }
        PrivateTab tab = currentPrivateTab();
        if (tab == null) {
            session.sendToAll(text);
            everyone.mine(text);
        } else if (isOnline(tab)) {
            session.sendPrivate(tab.peer(), text);
            tab.pane.mine(text);
        } else {
            tab.pane.notice(tab.peer() + " is offline.");
            return;
        }
        input.setText("");
    }

    private void sendFile() {
        PrivateTab tab = currentPrivateTab();
        if (session == null || tab == null || !isOnline(tab)) return;
        JFileChooser chooser = new JFileChooser();
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        File file = chooser.getSelectedFile();
        try {
            if (Files.size(file.toPath()) > ChatSession.MAX_FILE) {
                error("Files can be at most " + size(ChatSession.MAX_FILE) + ".");
                return;
            }
            byte[] content = Files.readAllBytes(file.toPath());
            session.sendFile(tab.peer(), file.getName(), content);
            tab.pane.notice("Sending " + file.getName() + " (" + size(content.length) + ")");
        } catch (IOException e) {
            error("Cannot read the file: " + e.getMessage());
        }
    }

    // ---- display ----

    private PrivateTab tabFor(Peer peer) {
        PrivateTab tab = privateTabs.computeIfAbsent(peer.id(), id -> {
            PrivateTab created = new PrivateTab(peer);
            tabs.addTab(created.title(), created);
            created.pane.notice("Private chat with " + peer + ". Only the two of you can read it.");
            return created;
        });
        tab.setPeer(peer);
        return tab;
    }

    private void showTitle(PrivateTab tab) {
        tabs.setTitleAt(tabs.indexOfComponent(tab), tab.title());
    }

    /** Counts something new in a private tab, unless the user is looking at it. */
    private void countUnread(PrivateTab tab) {
        if (tab == currentPrivateTab()) return;
        tab.addUnread();
        showTitle(tab);
    }

    private void showOnline(List<Peer> peers) {
        onlineModel.clear();
        onlineModel.addElement(nickname + "#" + Identity.fingerprint(identity.publicKey()).substring(0, 4) + " (Me)");
        peers.forEach(onlineModel::addElement);
        refresh();
    }

    private void refresh() {
        boolean connected = session != null, idle = !connected && !busy;
        PrivateTab tab = currentPrivateTab();
        generateKeys.setEnabled(idle);
        connect.setEnabled(idle && identity != null);
        disconnect.setEnabled(connected && !busy);
        clientMode.setEnabled(idle);
        gatewayMode.setEnabled(idle);
        gatewayList.setEnabled(idle);
        input.setEnabled(connected && !busy);
        send.setEnabled(connected && !busy);
        sendFile.setEnabled(connected && !busy && tab != null && isOnline(tab));
        sendFile.setToolTipText("Open a private chat first");
        refreshStatus();
    }

    private void refreshStatus() {
        String mode = gatewayMode.isSelected() ? "Gateway" : "Client";
        ChatSession current = session;
        if (current == null) {
            status.setText(mode + "  |  " + (identity == null ? "No keys yet" : "Keys ready") + "  |  Offline");
            return;
        }
        Overlay.Stats s = current.stats();
        status.setText(mode + "  |  Online  |  packets sent " + s.sent() + ", received " + s.received()
                + ", relayed " + s.relayed() + ", duplicates dropped " + s.duplicates() + ", lost " + s.lost());
    }

    private static String size(long bytes) {
        return bytes < 1024 ? bytes + " bytes" : bytes < 1024 * 1024 ? bytes / 1024 + " KB"
                : bytes / (1024 * 1024) + " MB";
    }

    private void error(String message) {
        JOptionPane.showMessageDialog(this, message, "Error", JOptionPane.ERROR_MESSAGE);
    }

    private void offerFile(Peer from, String name, byte[] content) {
        PrivateTab tab = tabFor(from);
        countUnread(tab);
        String what = name + " (" + size(content.length) + ")";
        tab.pane.notice(from + " sent you " + what);
        if (JOptionPane.showConfirmDialog(this, from + " sent you " + what + ".\nSave it?", "File received",
                JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) {
            tab.pane.notice("File refused.");
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File(chooser.getCurrentDirectory(), "received-" + name));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        File target = chooser.getSelectedFile();
        if (target.exists() && JOptionPane.showConfirmDialog(this, target + " exists. Replace it?",
                "Save file", JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) return;
        try {
            Files.write(target.toPath(), content);
            tab.pane.notice("Saved as " + target);
        } catch (IOException e) {
            error("Cannot save the file: " + e.getMessage());
        }
    }

    /** Moves everything the session reports over to the Swing thread. */
    private final class Events implements ChatListener {
        @Override public void joined(Peer peer) {
            SwingUtilities.invokeLater(() ->
                    everyone.notice(peer + " has come online. Public key registered."));
        }

        @Override public void left(Peer peer, String reason) {
            SwingUtilities.invokeLater(() -> {
                everyone.notice(peer + " " + reason + ".");
                PrivateTab tab = privateTabs.get(peer.id());
                if (tab != null) tab.hideProgress();
            });
        }

        @Override public void online(List<Peer> peers) {
            SwingUtilities.invokeLater(() -> {
                if (session != null) showOnline(peers);
            });
        }

        @Override public void message(Peer from, String text, boolean isPrivate) {
            SwingUtilities.invokeLater(() -> {
                if (!isPrivate) {
                    everyone.theirs(from.toString(), text);
                    return;
                }
                PrivateTab tab = tabFor(from);
                tab.pane.theirs(from.toString(), text);
                countUnread(tab);
            });
        }

        @Override public void file(Peer from, String name, byte[] content) {
            SwingUtilities.invokeLater(() -> offerFile(from, name, content));
        }

        @Override public void transfer(Peer peer, boolean sending, int done, int total) {
            SwingUtilities.invokeLater(() -> {
                if (session == null) return;
                PrivateTab tab = tabFor(peer);
                tab.showProgress(sending, done, total);
                if (sending && done == total) tab.pane.notice("All packets are sent.");
            });
        }

        @Override public void transferFailed(Peer peer) {
            SwingUtilities.invokeLater(() -> {
                PrivateTab tab = tabFor(peer);
                tab.hideProgress();
                tab.pane.notice("The file from " + peer + " could not be completed.");
            });
        }

        @Override public void notice(String text) {
            SwingUtilities.invokeLater(() -> everyone.notice(text));
        }
    }
}
