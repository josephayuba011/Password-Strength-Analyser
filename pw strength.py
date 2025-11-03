#!/usr/bin/env python3

import sys
import re
import json
import logging
import argparse
import secrets
import string
from datetime import datetime
from typing import Dict, List, Tuple
import zxcvbn

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('password_analysis.log'),
        logging.StreamHandler(sys.stdout)
    ]
)


class PasswordGenerator:
    @staticmethod
    def generate_strong_password(length: int = 16) -> str:
        characters = string.ascii_letters + string.digits + string.punctuation
        return ''.join(secrets.choice(characters) for _ in range(length))

    @staticmethod
    def generate_memorable_password(words: int = 4, separator: str = '-',
                                    capitalize: bool = True, add_numbers: bool = True) -> str:
        word_list = [
            'air', 'apple', 'art', 'autumn', 'beach', 'bear', 'bee', 'berry', 'bird', 'book', 'branch', 'breeze', 'butterfly',
            'canvas', 'cat', 'cloud', 'color', 'comet', 'cow', 'dawn', 'deer', 'desert', 'dew', 'dog', 'dolphin', 'door',
            'dream', 'dusk', 'earth', 'earthquake', 'eclipse', 'ember', 'fall', 'fear', 'field', 'fire', 'fish', 'flame',
            'flower', 'fog', 'forest', 'fox', 'frog', 'frost', 'fruit', 'galaxy', 'garden', 'grass', 'heart', 'hill', 'home',
            'hope', 'horse', 'ice', 'idea', 'insect', 'island', 'journey', 'joy', 'ladybug', 'leaf', 'light', 'lightning',
            'love', 'magic', 'meadow', 'memory', 'meteor', 'moon', 'mountain', 'music', 'night', 'oak', 'ocean', 'orbit',
            'paint', 'park', 'path', 'peace', 'pebble', 'pine', 'planet', 'poem', 'rabbit', 'rain', 'rainbow', 'river',
            'rock', 'root', 'rose', 'sand', 'season', 'secret', 'seed', 'shadow', 'sheep', 'shore', 'sky', 'smoke', 'snake',
            'snow', 'soil', 'song', 'soul', 'sound', 'spark', 'spirit', 'spring', 'star', 'steam', 'stone', 'storm', 'story',
            'summer', 'sun', 'sunrise', 'sunset', 'thought', 'thunder', 'time', 'tulip', 'turtle', 'twilight', 'universe',
            'valley', 'vegetable', 'voice', 'wave', 'whisper', 'wind', 'window', 'winter', 'wolf', 'wood', 'world'
        ]

        secure_random = secrets.SystemRandom()
        selected_words = secure_random.sample(word_list, words)

        # selected_words = secrets.sample(word_list, words)

        if capitalize:
            selected_words = [word.capitalize() for word in selected_words]

        password = separator.join(selected_words)

        if add_numbers:
            num_numbers = secrets.randbelow(2) + 1
            numbers = ''.join(secrets.choice(string.digits) for _ in range(num_numbers))
            password += numbers

        return password

    @staticmethod
    def suggest_improvements(analysis: Dict) -> List[str]:
        suggestions = []
        custom = analysis['custom_analysis']
        zxcvbn = analysis['zxcvbn_analysis']

        for feedback in custom['feedback']:
            if feedback.startswith('✗'):
                if 'length' in feedback.lower():
                    suggestions.append("Increase password length to at least 12 characters")
                elif 'uppercase' in feedback.lower():
                    suggestions.append("Add uppercase letters (A-Z)")
                elif 'lowercase' in feedback.lower():
                    suggestions.append("Add lowercase letters (a-z)")
                elif 'digits' in feedback.lower():
                    suggestions.append("Add numbers (0-9)")
                elif 'symbols' in feedback.lower():
                    suggestions.append("Add symbols (!@#$%^&*)")
                elif 'common pattern' in feedback.lower():
                    suggestions.append("Avoid common patterns and sequences")

        if zxcvbn['feedback']:
            suggestions.extend(zxcvbn['feedback'])

        if analysis['length'] < 16:
            suggestions.append("Consider using 16+ characters for maximum security")

        if not suggestions:
            suggestions.append("Password is already strong! Consider using a password manager.")

        return suggestions


class EnhancedPasswordAnalyzer:
    def __init__(self):
        self.checks = [
            self._check_length,
            self._check_uppercase,
            self._check_lowercase,
            self._check_digits,
            self._check_symbols,
            self._check_common_patterns,
            self._check_entropy,
            self._check_uniqueness
        ]
        self.generator = PasswordGenerator()

    def _check_length(self, password: str) -> Tuple[bool, str]:
        length = len(password)
        if length >= 20:
            return True, f"Excellent length ({length} characters)"
        elif length >= 16:
            return True, f"Very good length ({length} characters)"
        elif length >= 12:
            return True, f"Good length ({length} characters)"
        elif length >= 8:
            return False, f"Short length ({length} characters) - recommend at least 12"
        else:
            return False, f"Very short ({length} characters) - minimum 8 required"

    def _check_uppercase(self, password: str) -> Tuple[bool, str]:
        count = len(re.findall(r'[A-Z]', password))
        if count >= 2:
            return True, f"Contains {count} uppercase letters"
        elif count == 1:
            return True, "Contains 1 uppercase letter"
        return False, "Missing uppercase letters"

    def _check_lowercase(self, password: str) -> Tuple[bool, str]:
        count = len(re.findall(r'[a-z]', password))
        if count >= 3:
            return True, f"Contains {count} lowercase letters"
        return True, f"Contains {count} lowercase letters"

    def _check_digits(self, password: str) -> Tuple[bool, str]:
        count = len(re.findall(r'\d', password))
        if count >= 2:
            return True, f"Contains {count} digits"
        elif count == 1:
            return True, "Contains 1 digit"
        return False, "Missing digits"

    def _check_symbols(self, password: str) -> Tuple[bool, str]:
        count = len(re.findall(r'[!@#$%^&*()_+\-=\[\]{};:\'",.<>/?\\|`~]', password))
        if count >= 2:
            return True, f"Contains {count} symbols"
        elif count == 1:
            return True, "Contains 1 symbol"
        return False, "Missing symbols"

    def _check_common_patterns(self, password: str) -> Tuple[bool, str]:
        common_patterns = [
            (r'^[0-9]+$', "All numbers"),
            (r'^[a-zA-Z]+$', "All letters"),
            (r'(password|123456|qwerty|admin|welcome|letmein)', "Common weak password"),
            (r'(.)\1{3,}', "Repeated characters"),
            (
            r'(0123|1234|2345|3456|4567|5678|6789|7890|0987|9876|8765|7654|6543|5432|4321|3210)', "Sequential numbers"),
            (r'(qwert|asdfg|zxcvb|yuiop|hjkl|bnm)', "Keyboard pattern"),
            (r'(\d{4}-\d{2}-\d{2})|(\d{2}/\d{2}/\d{4})', "Date pattern")
        ]

        for pattern, description in common_patterns:
            if re.search(pattern, password, re.IGNORECASE):
                return False, f"Contains common pattern: {description}"

        return True, "No common weak patterns detected"

    def _check_entropy(self, password: str) -> Tuple[bool, str]:
        char_sets = 0
        if re.search(r'[a-z]', password): char_sets += 1
        if re.search(r'[A-Z]', password): char_sets += 1
        if re.search(r'\d', password): char_sets += 1
        if re.search(r'[^a-zA-Z0-9]', password): char_sets += 1

        entropy_per_char = {1: 4.7, 2: 5.7, 3: 6.6, 4: 6.9}
        entropy = len(password) * entropy_per_char.get(char_sets, 4.0)

        if entropy >= 80:
            return True, f"High entropy (~{entropy:.1f} bits)"
        elif entropy >= 60:
            return True, f"Moderate entropy (~{entropy:.1f} bits)"
        else:
            return False, f"Low entropy (~{entropy:.1f} bits) - recommend more complexity"

    def _check_uniqueness(self, password: str) -> Tuple[bool, str]:
        unique_chars = len(set(password))
        diversity = (unique_chars / len(password)) * 100 if password else 0

        if diversity >= 80:
            return True, f"High character diversity ({diversity:.1f}%)"
        elif diversity >= 60:
            return True, f"Good character diversity ({diversity:.1f}%)"
        else:
            return False, f"Low character diversity ({diversity:.1f}%) - many repeated characters"

    def perform_custom_checks(self, password: str) -> Dict:
        results = {
            'passed': 0,
            'failed': 0,
            'feedback': [],
            'score': 0
        }

        for check in self.checks:
            passed, message = check(password)
            if passed:
                results['passed'] += 1
                results['feedback'].append(f"✓ {message}")
            else:
                results['failed'] += 1
                results['feedback'].append(f"✗ {message}")

        results['score'] = int((results['passed'] / len(self.checks)) * 100)
        return results

    def perform_zxcvbn_analysis(self, password: str) -> Dict:
        result = zxcvbn.zxcvbn(password)
        return {
            'score': result['score'],
            'crack_time': result['crack_times_display']['offline_slow_hashing_1e4_per_second'],
            'feedback': result['feedback']['suggestions'],
            'guesses': result['guesses'],
            'guesses_log10': result['guesses_log10']
        }

    def analyze(self, password: str) -> Dict:
        if not password:
            return {'error': 'No password provided'}

        custom_results = self.perform_custom_checks(password)
        zxcvbn_results = self.perform_zxcvbn_analysis(password)

        return {
            'password': password,
            'masked_password': '*' * len(password),
            'length': len(password),
            'timestamp': datetime.now().isoformat(),
            'custom_analysis': custom_results,
            'zxcvbn_analysis': zxcvbn_results,
            'overall_strength': self._determine_strength(custom_results, zxcvbn_results),
            'suggestions': self.generator.suggest_improvements({
                'custom_analysis': custom_results,
                'zxcvbn_analysis': zxcvbn_results,
                'length': len(password)
            })
        }

    def _determine_strength(self, custom: Dict, zxcvbn: Dict) -> str:
        zxcvbn_score = zxcvbn['score']
        custom_score = custom['score']

        if zxcvbn_score == 4 and custom_score >= 80:
            return "Very Strong"
        elif zxcvbn_score >= 3 and custom_score >= 70:
            return "Strong"
        elif zxcvbn_score >= 2 and custom_score >= 50:
            return "Moderate"
        elif zxcvbn_score >= 1 and custom_score >= 30:
            return "Weak"
        else:
            return "Very Weak"

    def analyze_batch(self, file_path: str) -> Dict:
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                passwords = [line.strip() for line in f if line.strip()]

            results = {
                'total_passwords': len(passwords),
                'strong_passwords': 0,
                'weak_passwords': 0,
                'average_length': 0,
                'analyses': [],
                'summary': {}
            }

            total_length = 0
            strength_count = {'Very Strong': 0, 'Strong': 0, 'Moderate': 0, 'Weak': 0, 'Very Weak': 0}

            for password in passwords:
                analysis = self.analyze(password)
                results['analyses'].append(analysis)

                total_length += len(password)
                strength_count[analysis['overall_strength']] += 1

                if analysis['overall_strength'] in ['Very Strong', 'Strong']:
                    results['strong_passwords'] += 1
                else:
                    results['weak_passwords'] += 1

            results['average_length'] = total_length / len(passwords) if passwords else 0
            results['summary'] = strength_count

            return results

        except FileNotFoundError:
            logging.error(f"File not found: {file_path}")
            return {'error': 'File not found'}
        except Exception as e:
            logging.error(f"Error processing batch file: {e}")
            return {'error': str(e)}

    def save_to_json(self, analysis: Dict, filename: str = None) -> bool:
        if filename is None:
            filename = f"password_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        try:
            safe_analysis = analysis.copy()
            safe_analysis['password'] = 'REDACTED'

            with open(filename, 'w') as f:
                json.dump(safe_analysis, f, indent=2)

            logging.info(f"Results saved to {filename}")
            return True

        except Exception as e:
            logging.error(f"Failed to save results: {e}")
            return False

    def save_batch_report(self, batch_analysis: Dict, filename: str = None) -> bool:
        if filename is None:
            filename = f"batch_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        try:
            safe_analysis = batch_analysis.copy()
            for analysis in safe_analysis.get('analyses', []):
                analysis['password'] = 'REDACTED'

            with open(filename, 'w') as f:
                json.dump(safe_analysis, f, indent=2)

            logging.info(f"Batch report saved to {filename}")
            return True

        except Exception as e:
            logging.error(f"Failed to save batch report: {e}")
            return False

    def print_results(self, analysis: Dict):
        print("\n" + "=" * 70)
        print("PASSWORD STRENGTH ANALYSIS")
        print("-" * 70)

        print(f"Password: {analysis['masked_password']}")
        print(f"Length: {analysis['length']} characters")
        print(f"Overall Strength: {analysis['overall_strength']}")

        print("\nCUSTOM CHECKS:")
        print("-" * 30)
        for feedback in analysis['custom_analysis']['feedback']:
            print(f"  {feedback}")
        print(f"  Score: {analysis['custom_analysis']['score']}/100")

        print("\nZXCVBN ANALYSIS:")
        print("-" * 30)
        print(f"  Score: {analysis['zxcvbn_analysis']['score']}/4")
        print(f"  Estimated Crack Time: {analysis['zxcvbn_analysis']['crack_time']}")
        print(f"  Guesses Required: {analysis['zxcvbn_analysis']['guesses']:,.0f}")

        print("\nSUGGESTIONS FOR IMPROVEMENT:")
        print("-" * 30)
        for i, suggestion in enumerate(analysis['suggestions'], 1):
            print(f"  {i}. {suggestion}")

        print("\nGENERATED SUGGESTIONS:")
        print("-" * 30)
        print(f"  Strong Random: {self.generator.generate_strong_password(16)}")
        print(f"  Memorable: {self.generator.generate_memorable_password()}")

        print("=" * 70)

    def print_batch_summary(self, batch_analysis: Dict):
        print("\n" + "=" * 70)
        print("BATCH PASSWORD ANALYSIS SUMMARY")
        print("=" * 70)

        print(f"Total Passwords Analyzed: {batch_analysis['total_passwords']}")
        print(f"Strong Passwords: {batch_analysis['strong_passwords']}")
        print(f"Weak Passwords: {batch_analysis['weak_passwords']}")
        print(f"Average Length: {batch_analysis['average_length']:.1f} characters")

        print("\nSTRENGTH DISTRIBUTION:")
        print("-" * 25)
        for strength, count in batch_analysis['summary'].items():
            percentage = (count / batch_analysis['total_passwords']) * 100
            print(f"  {strength}: {count} ({percentage:.1f}%)")

        print("=" * 70)


def launch_gui():
    try:
        import tkinter as tk
        from tkinter import ttk, messagebox, scrolledtext
    except ImportError:
        print("Tkinter is not available. Please use the CLI interface.")
        return

    class PasswordAnalyzerGUI:
        def __init__(self, root):
            self.root = root
            self.root.title("Enhanced Password Analyzer")
            self.root.geometry("800x700")
            self.analyzer = EnhancedPasswordAnalyzer()
            self.generator = PasswordGenerator()

            self.setup_ui()

        def setup_ui(self):
            main_frame = ttk.Frame(self.root, padding="10")
            main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))

            title_label = ttk.Label(main_frame, text=" Password Analyzer GUI",
                                    font=('Arial', 16, 'bold'))
            title_label.grid(row=0, column=0, columnspan=2, pady=(0, 20))

            ttk.Label(main_frame, text="Enter Password:").grid(row=1, column=0, sticky=tk.W, pady=5)
            self.password_var = tk.StringVar()
            password_entry = ttk.Entry(main_frame, textvariable=self.password_var, show="*", width=50)
            password_entry.grid(row=1, column=1, sticky=(tk.W, tk.E), pady=5, padx=(10, 0))

            button_frame = ttk.Frame(main_frame)
            button_frame.grid(row=2, column=0, columnspan=2, pady=10)

            ttk.Button(button_frame, text="Analyze Password",
                       command=self.analyze_password).pack(side=tk.LEFT, padx=5)
            ttk.Button(button_frame, text="Generate Strong",
                       command=self.generate_strong).pack(side=tk.LEFT, padx=5)
            ttk.Button(button_frame, text="Generate Memorable",
                       command=self.generate_memorable).pack(side=tk.LEFT, padx=5)
            ttk.Button(button_frame, text="Clear",
                       command=self.clear_results).pack(side=tk.LEFT, padx=5)

            ttk.Label(main_frame, text="Analysis Results:").grid(row=3, column=0, sticky=tk.W, pady=(20, 5))

            self.results_text = scrolledtext.ScrolledText(main_frame, width=80, height=25, wrap=tk.WORD)
            self.results_text.grid(row=4, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=5)

            self.root.columnconfigure(0, weight=1)
            self.root.rowconfigure(0, weight=1)
            main_frame.columnconfigure(1, weight=1)
            main_frame.rowconfigure(4, weight=1)

        def analyze_password(self):
            password = self.password_var.get().strip()
            if not password:
                messagebox.showwarning("Input Error", "Please enter a password to analyze.")
                return

            try:
                analysis = self.analyzer.analyze(password)
                self.display_results(analysis)
            except Exception as e:
                messagebox.showerror("Analysis Error", f"Error analyzing password: {str(e)}")

        def generate_strong(self):
            strong_pass = self.generator.generate_strong_password(16)
            self.password_var.set(strong_pass)
            self.analyze_password()

        def generate_memorable(self):
            memorable_pass = self.generator.generate_memorable_password()
            self.password_var.set(memorable_pass)
            self.analyze_password()

        def clear_results(self):
            self.password_var.set("")
            self.results_text.delete(1.0, tk.END)

        def display_results(self, analysis):
            self.results_text.delete(1.0, tk.END)

            results = f"""
PASSWORD STRENGTH ANALYSIS
{'-' * 70}

Password: {analysis['masked_password']}
Length: {analysis['length']} characters
Overall Strength: {analysis['overall_strength']}

CUSTOM CHECKS:
{'-' * 30}
"""

            for feedback in analysis['custom_analysis']['feedback']:
                results += f"  {feedback}\n"
            results += f"  Score: {analysis['custom_analysis']['score']}/100\n"

            results += f"""
ZXCVBN ANALYSIS:
{'-' * 30}
  Score: {analysis['zxcvbn_analysis']['score']}/4
  Estimated Crack Time: {analysis['zxcvbn_analysis']['crack_time']}
  Guesses Required: {analysis['zxcvbn_analysis']['guesses']:,.0f}

SUGGESTIONS FOR IMPROVEMENT:
{'-' * 30}
"""

            for i, suggestion in enumerate(analysis['suggestions'], 1):
                results += f"  {i}. {suggestion}\n"

            results += f"""
GENERATED SUGGESTIONS:
{'-' * 30}
  Strong Random: {self.generator.generate_strong_password(16)}
  Memorable: {self.generator.generate_memorable_password()}
{'=' * 70}
"""

            self.results_text.insert(1.0, results)

            def save_analysis_to_txt(analysis_text, filename="password_analysis.txt"):
                with open(filename, 'w', encoding='utf-8') as file:
                    file.write(analysis_text)

            # Usage
            save_analysis_to_txt(results)

    root = tk.Tk()
    app = PasswordAnalyzerGUI(root)
    root.mainloop()



def run_cli():
    parser = argparse.ArgumentParser(
        description='Enhanced Password Strength Analyzer',
        epilog='Examples:\n'
               '  python password_analyzer.py -p "MyPassword123!"\n'
               '  python password_analyzer.py --batch passwords.txt\n'
               '  python password_analyzer.py --generate-suggestions'
    )

    parser.add_argument('-p', '--password', help='Single password to analyze')
    parser.add_argument('-b', '--batch', help='Batch analyze passwords from file')
    parser.add_argument('-o', '--output', help='Output file for results')
    parser.add_argument('--generate', action='store_true',
                        help='Generate password suggestions')
    parser.add_argument('--gui', action='store_true', help='Launch GUI interface')

    args = parser.parse_args()

    if args.gui:
        launch_gui()
        return

    analyzer = EnhancedPasswordAnalyzer()
    generator = PasswordGenerator()

    if args.batch:
        print(f"Analyzing passwords from: {args.batch}")
        batch_results = analyzer.analyze_batch(args.batch)

        if 'error' in batch_results:
            print(f"Error: {batch_results['error']}")
            return

        analyzer.print_batch_summary(batch_results)

        if args.output:
            analyzer.save_batch_report(batch_results, args.output)

    elif args.generate:
        print("Generated Password Suggestions:")
        print("=" * 40)
        print(f"1. Strong Random: {generator.generate_strong_password(16)}")
        print(f"2. Memorable: {generator.generate_memorable_password()}")
        print(f"3. Extra Strong: {generator.generate_strong_password(20)}")
        print(f"4. Memorable with Symbols: {generator.generate_memorable_password().replace('-', '@')}")

    elif args.password:
        analysis = analyzer.analyze(args.password)
        analyzer.print_results(analysis)

        if args.output:
            analyzer.save_to_json(analysis, args.output)

    else:
        print("Enhanced Password Analyzer - Interactive Mode")
        print("Choose an option:")
        print("1. Analyze single password")
        print("2. Analyze batch from file")
        print("3. Generate password suggestions")
        print("4. Exit")

        try:
            while True:
                choice = input("\nEnter choice (1-4): ").strip()

                if choice == '1':
                    password = input("Enter password: ").strip()
                    if password:
                        analysis = analyzer.analyze(password)
                        analyzer.print_results(analysis)

                        save = input("Save results? (y/n): ").lower()
                        if save in ['y', 'yes']:
                            analyzer.save_to_json(analysis)

                elif choice == '2':
                    file_path = input("Enter file path: ").strip()
                    if file_path:
                        batch_results = analyzer.analyze_batch(file_path)
                        if 'error' not in batch_results:
                            analyzer.print_batch_summary(batch_results)

                            save = input("Save batch report? (y/n): ").lower()
                            if save in ['y', 'yes']:
                                analyzer.save_batch_report(batch_results)

                elif choice == '3':
                    print("\nGenerated Suggestions:")
                    print(f"Random: {generator.generate_strong_password(16)}")
                    print(f"Memorable: {generator.generate_memorable_password()}")

                elif choice == '4':
                    break

                else:
                    print("Invalid choice. Please enter 1-4.")

        except KeyboardInterrupt:
            print("\nExiting...")
            sys.exit(0)


if __name__ == "__main__":
    run_cli()