package ytt.ui;

import java.awt.BorderLayout;
import java.awt.GridLayout;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import ytt.chat.Peer;

/** A private conversation, with a progress bar while a file is on its way. */
final class PrivateTab extends JPanel {
    final ChatPane pane = new ChatPane();
    private final JProgressBar sending = progressBar();
    private final JProgressBar receiving = progressBar();
    private Peer peer;
    private int unread;

    PrivateTab(Peer peer) {
        super(new BorderLayout());
        this.peer = peer;
        JPanel bars = new JPanel(new GridLayout(0, 1));
        bars.add(sending);
        bars.add(receiving);
        add(new JScrollPane(pane));
        add(bars, BorderLayout.SOUTH);
    }

    private static JProgressBar progressBar() {
        JProgressBar bar = new JProgressBar();
        bar.setStringPainted(true);
        bar.setVisible(false);
        return bar;
    }

    Peer peer() {
        return peer;
    }

    /** After a reconnect the same person is a new object. */
    void setPeer(Peer peer) {
        this.peer = peer;
    }

    void addUnread() {
        unread++;
    }

    void markRead() {
        unread = 0;
    }

    String title() {
        return unread == 0 ? peer.toString() : peer + " (" + unread + ")";
    }

    void showProgress(boolean isSending, int done, int total) {
        JProgressBar bar = isSending ? sending : receiving;
        bar.setMaximum(total);
        bar.setValue(done);
        bar.setString((isSending ? "Sending: " : "Receiving: ") + done + " of " + total + " packets");
        bar.setVisible(done < total);
    }

    void hideProgress() {
        sending.setVisible(false);
        receiving.setVisible(false);
    }
}
