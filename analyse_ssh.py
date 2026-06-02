"""
Analyse de logs SSH - Détection des IPs suspectes
Auteur : Dewitte Mathieu
Date : 2024-06-15
Version : 1.0
"""

import os
import re
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
from collections import Counter
from datetime import datetime

SEUIL = 3


def analyser_logs(chemin):
    # Vérification : le fichier existe-t-il ?
    if not os.path.exists(chemin):
        raise FileNotFoundError(f"Fichier introuvable : {chemin}")

    tentatives = Counter()
    with open(chemin, encoding="utf-8") as f:
        for ligne in f:
            if "Failed password" in ligne:
                match = re.search(r"from ([\d.]+)", ligne)
                if match:
                    tentatives[match.group(1)] += 1
    return tentatives


def generer_rapport_txt(tentatives, chemin_sortie="rapport_bruteforce.txt"):
    suspects = {ip: n for ip, n in tentatives.items() if n >= SEUIL}
    date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open(chemin_sortie, "w", encoding="utf-8") as f:
        f.write("=== Rapport Brute Force SSH ===\n")
        f.write(f"Généré le : {date}\n")
        f.write(f"Seuil     : {SEUIL} tentatives\n")
        f.write("=" * 35 + "\n\n")
        if not suspects:
            f.write("Aucune IP suspecte détectée.\n")
        else:
            f.write(f"IPs suspectes ({len(suspects)}) :\n\n")
            for ip, nb in sorted(suspects.items(), key=lambda x: -x[1]):
                f.write(f"  {ip:<18} → {nb} tentatives\n")

    return chemin_sortie


# ── Interface graphique ────────────────────────────────────────────

def choisir_fichier():
    chemin = filedialog.askopenfilename(
        title="Sélectionner le fichier log SSH",
        filetypes=[("Fichiers log", "*.log"), ("Tous les fichiers", "*.*")]
    )
    if chemin:
        label_fichier.config(text=chemin)
        btn_analyser.config(state="normal")


def lancer_analyse():
    chemin = label_fichier.cget("text")
    if not chemin:
        messagebox.showwarning("Attention", "Veuillez sélectionner un fichier.")
        return

    tentatives = analyser_logs(chemin)
    suspects = {ip: n for ip, n in tentatives.items() if n >= SEUIL}

    # Afficher les résultats dans la zone de texte
    zone_texte.config(state="normal")
    zone_texte.delete("1.0", tk.END)

    zone_texte.insert(tk.END, f"=== Rapport Brute Force SSH ===\n")
    zone_texte.insert(tk.END, f"Généré le : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    zone_texte.insert(tk.END, f"Seuil     : {SEUIL} tentatives\n")
    zone_texte.insert(tk.END, "=" * 35 + "\n\n")

    if not suspects:
        zone_texte.insert(tk.END, "✅ Aucune IP suspecte détectée.\n")
    else:
        zone_texte.insert(tk.END, f"🚨 IPs suspectes ({len(suspects)}) :\n\n")
        for ip, nb in sorted(suspects.items(), key=lambda x: -x[1]):
            zone_texte.insert(tk.END, f"  {ip:<18} → {nb} tentatives\n")

    zone_texte.config(state="disabled")
    btn_exporter.config(state="normal")

    # Stocker pour export
    app._tentatives = tentatives


def exporter_rapport():
    chemin = filedialog.asksaveasfilename(
        title="Enregistrer le rapport",
        defaultextension=".txt",
        initialfile="rapport_bruteforce.txt",
        filetypes=[("Fichiers texte", "*.txt")]
    )
    if chemin:
        generer_rapport_txt(app._tentatives, chemin)
        messagebox.showinfo("Succès", f"Rapport enregistré :\n{chemin}")


# ── Construction de la fenêtre ─────────────────────────────────────

app = tk.Tk()
app.title("Analyse SSH - Brute Force Detector")
app.geometry("600x480")
app.resizable(False, False)
app._tentatives = None

# Titre
tk.Label(app, text="🔐 Analyse SSH - Détection Brute Force",
        font=("Helvetica", 14, "bold")).pack(pady=12)

# Sélection fichier
frame_fichier = tk.Frame(app)
frame_fichier.pack(fill="x", padx=20)

tk.Button(frame_fichier, text="📂 Choisir un fichier log",
        command=choisir_fichier, width=22).pack(side="left")

label_fichier = tk.Label(frame_fichier, text="Aucun fichier sélectionné",
                        fg="gray", anchor="w")
label_fichier.pack(side="left", padx=10)

# Bouton analyser
btn_analyser = tk.Button(app, text="🔍 Lancer l'analyse",
                        command=lancer_analyse, state="disabled",
                        bg="#2d7dd2", fg="white", font=("Helvetica", 11))
btn_analyser.pack(pady=10)

# Zone de résultats
zone_texte = scrolledtext.ScrolledText(app, width=70, height=16,
                                    state="disabled", font=("Courier", 10))
zone_texte.pack(padx=20, pady=5)

# Bouton exporter
btn_exporter = tk.Button(app, text="💾 Exporter rapport_bruteforce.txt",
                        command=exporter_rapport, state="disabled",
                        bg="#28a745", fg="white", font=("Helvetica", 11))
btn_exporter.pack(pady=8)

app.mainloop()